package com.sectenical.workflow;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sectenical.audit.AuditLog;
import com.sectenical.audit.AuditLogRepository;
import com.sectenical.common.EventOrigin;
import com.sectenical.telemetry.TelemetryEvent;
import com.sectenical.telemetry.TelemetryEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.List;
import java.util.Set;

@Service
public class WorkflowExecutionService {
    private static final Logger log=LoggerFactory.getLogger(WorkflowExecutionService.class);
    private final WorkflowRepository workflows;
    private final WorkflowExecutionRepository executions;
    private final WorkflowNodeExecutionRepository history;
    private final TelemetryEventRepository telemetry;
    private final WorkflowIntegrityService integrity;
    private final WorkflowDefinitionValidator validator;
    private final AuditLogRepository audit;
    private final ObjectMapper mapper;
    private final WorkflowNodeProcessor processor;
    private final TransactionTemplate transactions;
    private final int timeoutSeconds;

    public WorkflowExecutionService(WorkflowRepository workflows,WorkflowExecutionRepository executions,
            WorkflowNodeExecutionRepository history,TelemetryEventRepository telemetry,
            WorkflowIntegrityService integrity,WorkflowDefinitionValidator validator,
            AuditLogRepository audit,ObjectMapper mapper,WorkflowNodeProcessor processor,
            PlatformTransactionManager transactionManager,
            @Value("${sectenical.workflow.execution-timeout-seconds:60}") int timeoutSeconds){
        if(timeoutSeconds<1||timeoutSeconds>3600) throw new IllegalArgumentException("Workflow execution timeout must be between 1 and 3600 seconds.");
        this.workflows=workflows;this.executions=executions;this.history=history;this.telemetry=telemetry;
        this.integrity=integrity;this.validator=validator;this.audit=audit;this.mapper=mapper;
        this.processor=processor;this.transactions=new TransactionTemplate(transactionManager);
        this.transactions.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        this.timeoutSeconds=timeoutSeconds;
    }

    @PreAuthorize("hasRole('ADMIN')")
    public WorkflowExecution runOnTelemetry(Long workflowId,Long eventId){
        String actor=SecurityContextHolder.getContext().getAuthentication().getName();
        Long executionId=transactions.execute(status->begin(workflowId,eventId,actor));
        while(true){
            Work work=transactions.execute(status->claim(executionId));
            if(work==null) break;
            WorkflowNodeProcessor.Step result;
            try{
                result=processor.execute(work.type(),work.config(),work.event(),work.context());
            }catch(WorkflowNodeProcessor.NodeFailure ex){
                transactions.executeWithoutResult(status->complete(work,null,ex.status(),ex.getMessage()));
                break;
            }catch(RuntimeException ex){
                log.error("Unexpected workflow node failure for execution {} and node {}",executionId,work.nodeId());
                transactions.executeWithoutResult(status->complete(work,null,"FAILED","Workflow node failed unexpectedly."));
                break;
            }
            Boolean more=transactions.execute(status->complete(work,result,null,null));
            if(!Boolean.TRUE.equals(more)) break;
        }
        return transactions.execute(status->executions.findById(executionId).orElseThrow());
    }

    @PreAuthorize("hasRole('ADMIN')")
    public void cancel(Long executionId){
        String actor=SecurityContextHolder.getContext().getAuthentication().getName();
        Boolean cancelled=transactions.execute(status->{
            WorkflowExecution execution=executions.findForUpdate(executionId)
                .orElseThrow(()->new IllegalArgumentException("Execution not found."));
            if(!"RUNNING".equals(execution.getStatus())||execution.getDeadlineAt()==null)
                throw new IllegalArgumentException("Execution is not cancellable.");
            if(expired(execution)){
                closeRunningNode(executionId,"TIMED_OUT","Execution deadline exceeded.");
                finish(execution,"TIMED_OUT","Execution deadline exceeded.","SYSTEM");
                return false;
            }
            closeRunningNode(executionId,"CANCELLED","Execution cancelled by an administrator.");
            finish(execution,"CANCELLED","Execution cancelled by an administrator.",actor);
            return true;
        });
        if(!Boolean.TRUE.equals(cancelled)) throw new IllegalArgumentException("Execution has already timed out.");
    }

    void expireOverdueExecutions(){
        List<Long> ids=transactions.execute(status->executions.findExpiredIds(Instant.now(),PageRequest.of(0,100)));
        for(Long id:ids){
            transactions.executeWithoutResult(status->{
                WorkflowExecution execution=executions.findForUpdate(id).orElseThrow();
                if("RUNNING".equals(execution.getStatus())&&expired(execution)){
                    closeRunningNode(id,"TIMED_OUT","Execution deadline exceeded.");
                    finish(execution,"TIMED_OUT","Execution deadline exceeded.","SYSTEM");
                }
            });
        }
    }

    private Long begin(Long workflowId,Long eventId,String actor){
        Workflow workflow=workflows.findForExecution(workflowId).orElseThrow(()->new IllegalArgumentException("Workflow not found."));
        TelemetryEvent event=telemetry.findById(eventId).orElseThrow(()->new IllegalArgumentException("Telemetry event not found."));
        String definition=approvedDefinition(workflow);
        JsonNode graph=readJson(definition);
        JsonNode start=null;
        for(JsonNode node:graph.path("nodes"))
            if(node.path("type").asText().equals("Tetragon Event Trigger")) start=node;
        if(start==null) throw new IllegalArgumentException("This execution path requires a Tetragon Event Trigger.");
        if(event.getSource()==null||!event.getSource().startsWith("TETRAGON:"))
            throw new IllegalArgumentException("Only Tetragon API-labelled records can be evaluated.");
        if(executions.existsByWorkflowIdAndTriggerEventId(workflowId,eventId))
            throw new IllegalArgumentException("This workflow has already evaluated the telemetry record.");

        WorkflowExecution execution=new WorkflowExecution(workflow,"RUNNING",actor);
        execution.setTriggerEventId(eventId);
        execution.setDefinitionHash(integrity.sha256(definition));
        execution.setOrigin(EventOrigin.TETRAGON_API);
        ObjectNode context=mapper.createObjectNode().put("eventType",event.getEventType());
        execution.initialize(start.path("id").asText(),writeJson(context),
            Instant.now().plusSeconds(timeoutSeconds),fingerprint(event));
        executions.saveAndFlush(execution);
        audit.save(new AuditLog(actor,"WORKFLOW_EXECUTION_STARTED","Workflow "+workflowId+" execution "+execution.getId()+" telemetry "+eventId));
        return execution.getId();
    }

    private Work claim(Long executionId){
        WorkflowExecution execution=executions.findForUpdate(executionId).orElseThrow();
        if(!"RUNNING".equals(execution.getStatus())) return null;
        if(expired(execution)){
            finish(execution,"TIMED_OUT","Execution deadline exceeded.","SYSTEM");
            return null;
        }
        JsonNode graph=verifiedGraph(execution);
        if(graph==null) return null;
        TelemetryEvent event=telemetry.findById(execution.getTriggerEventId()).orElseThrow();
        if(!execution.getEventFingerprint().equals(fingerprint(event))){
            finish(execution,"FAILED","Recorded telemetry changed during execution.","SYSTEM");
            return null;
        }
        JsonNode node=findNode(graph,execution.getNextNodeId());
        if(node==null){
            finish(execution,"FAILED","The next workflow node is unavailable.","SYSTEM");
            return null;
        }
        if(history.findFirstByWorkflowExecutionIdAndStatus(executionId,"RUNNING").isPresent())
            throw new IllegalStateException("Execution already has a running node.");
        WorkflowNodeExecution nodeExecution=history.saveAndFlush(new WorkflowNodeExecution(execution,
            node.path("id").asText(),node.path("type").asText(),Instant.now()));
        ObjectNode context=readContext(execution.getContextJson());
        return new Work(executionId,nodeExecution.getId(),node.path("id").asText(),node.path("type").asText(),
            node.path("config").deepCopy(),event,context,graph);
    }

    private boolean complete(Work work,WorkflowNodeProcessor.Step result,String failureStatus,String failureMessage){
        WorkflowExecution execution=executions.findForUpdate(work.executionId()).orElseThrow();
        WorkflowNodeExecution node=history.findById(work.nodeExecutionId()).orElseThrow();
        if(!"RUNNING".equals(execution.getStatus())) return false;
        if(expired(execution)){
            node.finish("TIMED_OUT",null,"Execution deadline exceeded.");
            finish(execution,"TIMED_OUT","Execution deadline exceeded.","SYSTEM");
            return false;
        }
        if(verifiedGraph(execution)==null){
            node.finish("FAILED",null,"Workflow definition changed during execution.");
            return false;
        }
        TelemetryEvent event=telemetry.findById(execution.getTriggerEventId()).orElseThrow();
        if(!execution.getEventFingerprint().equals(fingerprint(event))){
            node.finish("FAILED",null,"Recorded telemetry changed during execution.");
            finish(execution,"FAILED","Recorded telemetry changed during execution.","SYSTEM");
            return false;
        }
        if(failureStatus!=null){
            node.finish(failureStatus,null,failureMessage);
            finish(execution,failureStatus,failureMessage,execution.getInitiatedBy());
            return false;
        }
        node.finish(result.status(),writeJson(result.output()),null);
        boolean partial=execution.isPartial()||result.status().equals("PARTIAL");
        if(result.terminalStatus()!=null){
            String terminal=result.terminalStatus();
            finish(execution,partial&&terminal.equals("SUCCEEDED")?"PARTIAL":terminal,result.status(),execution.getInitiatedBy());
            return false;
        }
        ObjectNode context=work.context();
        mergeOutputs(work.type(),result.output(),context);
        String next=nextNode(work.graph(),work.nodeId(),result.port());
        if(next==null){
            finish(execution,"FAILED","The selected workflow connection is unavailable.","SYSTEM");
            return false;
        }
        execution.advance(next,writeJson(context),partial);
        return true;
    }

    private JsonNode verifiedGraph(WorkflowExecution execution){
        Workflow workflow=workflows.findForExecution(execution.getWorkflow().getId()).orElseThrow();
        String definition;
        try{definition=approvedDefinition(workflow);}
        catch(IllegalArgumentException | IllegalStateException ex){
            finish(execution,"FAILED","Workflow approval or definition changed during execution.","SYSTEM");
            return null;
        }
        if(!execution.getDefinitionHash().equals(integrity.sha256(definition))){
            finish(execution,"FAILED","Workflow definition changed during execution.","SYSTEM");
            return null;
        }
        return readJson(definition);
    }

    private String approvedDefinition(Workflow workflow){
        if(!workflow.isActive()||!workflow.isApproved()) throw new IllegalArgumentException("Workflow must be active and approved.");
        String definition=integrity.designerDefinition(workflow);
        if(definition==null||definition.isBlank()) throw new IllegalArgumentException("A saved workflow definition is required.");
        String hash=integrity.sha256(definition);
        if(!hash.equals(workflow.getApprovedSha256())||!hash.equals(workflow.getCurrentSha256())
                ||!validator.validate(definition,true).isEmpty())
            throw new IllegalArgumentException("Approved workflow definition is invalid or has changed.");
        return definition;
    }

    private void mergeOutputs(String type,ObjectNode output,ObjectNode context){
        Set<String> fields=switch(type){
            case "Tetragon Event Trigger" -> Set.of("eventType","hostName","telemetryEventId","recordedAt","provenance");
            case "Process Execution Analysis" -> Set.of("execId","executable","uid","processId","hasObservations","analysisStatus","runtimeRuleMatched");
            case "Process Lifecycle Analysis" -> Set.of("lifecycleStatus");
            case "Network Connection Analysis" -> Set.of("networkRuleMatched");
            default -> Set.of();
        };
        fields.forEach(field->{if(output.has(field)) context.set(field,output.get(field));else context.remove(field);});
        String contextKey=switch(type){
            case "Process Execution Analysis" -> "processAnalysis";
            case "Process Ancestry Analysis" -> "processAncestry";
            case "Process Lifecycle Analysis" -> "processLifecycle";
            case "Network Connection Analysis" -> "networkAnalysis";
            case "Privilege Analysis" -> "privilegeAnalysis";
            case "Detection Rule Evaluation" -> "detectionRuleEvaluation";
            default -> null;
        };
        if(contextKey!=null) context.set(contextKey,output.deepCopy());
        if(type.equals("Privilege Analysis")){
            if(output.has("policyViolation")) context.set("privilegePolicyViolation",output.get("policyViolation"));
            else context.remove("privilegePolicyViolation");
        }
        if(type.equals("Detection Rule Evaluation")){
            if(output.has("ruleMatched")) context.set("detectionRuleMatched",output.get("ruleMatched"));
            else context.remove("detectionRuleMatched");
        }
    }
    private void closeRunningNode(Long executionId,String status,String message){
        history.findFirstByWorkflowExecutionIdAndStatus(executionId,"RUNNING")
            .ifPresent(node->node.finish(status,null,message));
    }
    private void finish(WorkflowExecution execution,String status,String message,String actor){
        execution.finish(status,message);
        audit.save(new AuditLog(actor,"WORKFLOW_EXECUTION_FINISHED",
            "Workflow "+execution.getWorkflow().getId()+" execution "+execution.getId()+" status "+status));
    }
    private boolean expired(WorkflowExecution execution){
        return execution.getDeadlineAt()!=null&&!Instant.now().isBefore(execution.getDeadlineAt());
    }
    private String fingerprint(TelemetryEvent event){
        ObjectNode data=mapper.createObjectNode().put("source",event.getSource()).put("sourceId",event.getSourceId())
            .put("eventType",event.getEventType()).put("observedAt",event.getObservedAt().toString()).put("payload",event.getPayloadJson());
        return integrity.sha256(writeJson(data));
    }
    private JsonNode findNode(JsonNode graph,String id){
        for(JsonNode node:graph.path("nodes")) if(node.path("id").asText().equals(id)) return node;
        return null;
    }
    private String nextNode(JsonNode graph,String source,String port){
        for(JsonNode edge:graph.path("connections"))
            if(edge.path("source").asText().equals(source)&&edge.path("output").asText("next").equals(port))
                return edge.path("target").asText();
        return null;
    }
    private ObjectNode readContext(String value){
        JsonNode result=readJson(value);
        if(!result.isObject()) throw new IllegalStateException("Workflow context is invalid.");
        return (ObjectNode)result;
    }
    private JsonNode readJson(String value){
        try{return mapper.readTree(value);}
        catch(JsonProcessingException ex){throw new IllegalStateException("Stored workflow JSON is invalid.",ex);}
    }
    private String writeJson(JsonNode value){
        try{return mapper.writeValueAsString(value);}
        catch(JsonProcessingException ex){throw new IllegalStateException("Workflow data could not be serialized.",ex);}
    }
    private record Work(Long executionId,Long nodeExecutionId,String nodeId,String type,JsonNode config,
                        TelemetryEvent event,ObjectNode context,JsonNode graph){}
}
