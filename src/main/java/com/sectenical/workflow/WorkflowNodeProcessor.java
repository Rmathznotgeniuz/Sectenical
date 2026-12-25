package com.sectenical.workflow;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sectenical.detection.DetectionEngine;
import com.sectenical.privilege.PrivilegeBaselineRepository;
import com.sectenical.telemetry.TelemetryEvent;
import com.sectenical.telemetry.TelemetryEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Locale;
import java.util.Set;

@Component
public class WorkflowNodeProcessor {
    private static final Set<String> BRANCH_FIELDS=Set.of("eventType","hostName","execId","executable","uid","processId",
        "hasObservations","runtimeRuleMatched","networkRuleMatched","detectionRuleMatched","privilegePolicyViolation","lifecycleStatus");
    private static final int MAX_LIFECYCLE_CANDIDATES=500;
    private final ObjectMapper mapper;
    private final PrivilegeBaselineRepository privileges;
    private final TelemetryEventRepository telemetry;

    public WorkflowNodeProcessor(ObjectMapper mapper,PrivilegeBaselineRepository privileges,TelemetryEventRepository telemetry){
        this.mapper=mapper;this.privileges=privileges;this.telemetry=telemetry;
    }

    public Step execute(String type,JsonNode config,TelemetryEvent event,ObjectNode context){
        return switch(type){
            case "Tetragon Event Trigger" -> trigger(config,event);
            case "Process Execution Analysis" -> analyze(config,event);
            case "Process Ancestry Analysis" -> ancestry(event);
            case "Process Lifecycle Analysis" -> lifecycle(config,event);
            case "Network Connection Analysis" -> network(event);
            case "Privilege Analysis" -> privilege(event);
            case "Detection Rule Evaluation" -> evaluateRule(config,event);
            case "Conditional Branch" -> branch(config,context);
            case "End" -> {
                String completion=config.path("completionStatus").asText();
                String status=switch(completion){case "Success"->"SUCCEEDED";case "Failure"->"FAILED";default->"CANCELLED";};
                yield new Step("SUCCEEDED",null,status,mapper.createObjectNode().put("completionStatus",completion));
            }
            default -> throw new NodeFailure("NOT_CONFIGURED","No execution handler is available for this node type.");
        };
    }

    private Step trigger(JsonNode config,TelemetryEvent event){
        JsonNode payload=eventPayload(event);
        String host=payload.path("node_name").asText("");
        String source=event.getSource().substring("TETRAGON:".length());
        if(!config.path("eventType").asText().equals(event.getEventType())
                ||!matches(config.path("source").asText(""),source)
                ||!matches(config.path("host").asText(""),host)){
            return new Step("NOT_MATCHED",null,"NOT_MATCHED",mapper.createObjectNode().put("matched",false));
        }
        ObjectNode out=mapper.createObjectNode().put("matched",true).put("telemetryEventId",event.getId())
            .put("eventType",event.getEventType()).put("recordedAt",event.getObservedAt().toString())
            .put("provenance","TETRAGON_API_LABEL");
        if(!host.isBlank()) out.put("hostName",host);
        return new Step("SUCCEEDED","next",null,out);
    }

    private Step analyze(JsonNode config,TelemetryEvent event){
        if(!"process_exec".equals(event.getEventType()))
            throw new NodeFailure("FAILED","Process analysis requires a process_exec event.");
        JsonNode payload=eventPayload(event);
        JsonNode process=payload.path("process_exec");
        if(process.isMissingNode()) process=payload.path("event").path("process_exec");
        JsonNode proc=process.path("process");
        if(!proc.isObject()) throw new NodeFailure("FAILED","Process details are unavailable in the recorded event.");
        ObjectNode out=evidence(event,payload);
        processIdentity(process,proc,out);
        copyCredential(proc.path("process_credentials"),"uid",out);
        copyCredential(proc.path("process_credentials"),"euid",out);
        if(!out.has("euid")) copyCredential(proc,"uid","euid",out);
        copyString(proc,"arguments","arguments",out);
        copyString(proc,"cwd","workingDirectory",out);
        if(process.path("parent").isObject()){
            ObjectNode parent=mapper.createObjectNode();
            processIdentity(mapper.createObjectNode(),process.path("parent"),parent);
            if(!parent.isEmpty()) out.set("parentProcess",parent);
        }
        var findings=out.putArray("observations");
        if(out.has("executable")){
            String lower=out.path("executable").asText().toLowerCase(Locale.ROOT);
            String name=lower.substring(lower.lastIndexOf('/')+1);
            if(config.path("inspectInterpreter").asText().equals("Yes")
                    &&Set.of("sh","bash","dash","python","python3","perl","ruby","powershell","pwsh").contains(name))
                findings.add("Interpreter execution observed; this alone does not establish malicious activity.");
            if(config.path("inspectTemporaryPath").asText().equals("Yes")
                    &&(lower.startsWith("/tmp/")||lower.startsWith("/var/tmp/")||lower.startsWith("/dev/shm/")))
                findings.add("Executable path is under a recognized temporary directory.");
            out.put("hasObservations",!findings.isEmpty());
        }
        addAssessment(out,"runtimeRule",DetectionEngine.assessRuntimeExecutable(out.path("executable").asText(null)));
        out.put("analysisStatus",out.has("executable")?"PARTIAL":"INSUFFICIENT_EVIDENCE");
        return new Step("PARTIAL","next",null,out);
    }

    private Step ancestry(TelemetryEvent event){
        JsonNode payload=eventPayload(event);
        JsonNode operation=operation(payload,event,"process_exec");
        JsonNode current=operation.path("process"),parent=operation.path("parent");
        if(!current.isObject()) throw new NodeFailure("FAILED","Process details are unavailable in the recorded event.");
        ObjectNode out=evidence(event,payload);
        ObjectNode child=out.putObject("currentProcess");
        processIdentity(operation,current,child);
        if(parent.isObject()&&!parent.isEmpty()){
            ObjectNode parentOutput=out.putObject("parentProcess");
            processIdentity(mapper.createObjectNode(),parent,parentOutput);
            if(parentOutput.isEmpty()){
                out.remove("parentProcess");
                out.put("executionCorrelationStatus","PARENT_UNAVAILABLE");
            }else{
                out.put("executionCorrelationStatus","EMBEDDED_PARENT");
                addAssessment(out,"parentRuntimeRule",DetectionEngine.assessRuntimeExecutable(parentOutput.path("executable").asText(null)));
            }
        }else{
            out.put("executionCorrelationStatus","PARENT_UNAVAILABLE");
        }
        out.put("analysisStatus",out.has("parentProcess")?"PARTIAL":"INSUFFICIENT_EVIDENCE");
        return new Step("PARTIAL","next",null,out);
    }

    private Step network(TelemetryEvent event){
        JsonNode payload=eventPayload(event);
        JsonNode connection=operation(payload,event,"process_connect");
        ObjectNode out=networkOutput(event,payload,connection);
        out.put("analysisStatus",out.has("destinationPort")?"PARTIAL":"INSUFFICIENT_EVIDENCE");
        return new Step("PARTIAL","next",null,out);
    }

    private Step lifecycle(JsonNode config,TelemetryEvent event){
        JsonNode payload=eventPayload(event);
        JsonNode exit=operation(payload,event,"process_exit");
        JsonNode process=exit.path("process");
        if(!process.isObject()) throw new NodeFailure("FAILED","Process details are unavailable in the recorded exit event.");
        int seconds;
        try{seconds=Integer.parseInt(config.path("correlationWindowSeconds").asText());}
        catch(NumberFormatException ex){throw new NodeFailure("FAILED","A valid lifecycle correlation window is required.");}
        if(seconds<1||seconds>86400) throw new NodeFailure("FAILED","Lifecycle correlation window must be between 1 and 86400 seconds.");
        ObjectNode out=evidence(event,payload);
        processIdentity(exit,process,out);
        out.put("lifecycleStatus","EXIT_RECORDED");
        JsonNode status=exit.path("status");
        if(status.isIntegralNumber()&&status.canConvertToLong()&&status.longValue()>=0&&status.longValue()<=4294967295L)
            out.put("exitStatus",status.longValue());
        copyString(exit,"signal","exitSignal",out);
        Instant exitTime=timestamp(exit.path("time"));
        if(exitTime==null) exitTime=timestamp(payload.path("time"));
        if(exitTime!=null) out.put("exitTimestamp",exitTime.toString());
        if(!out.has("hostName")||!out.has("execId")){
            out.put("correlationStatus","IDENTITY_UNAVAILABLE");
        }else{
            var candidates=telemetry.findBySourceAndEventTypeAndObservedAtBetweenOrderByObservedAtDesc(
                event.getSource(),"process_exec",event.getObservedAt().minusSeconds(seconds),
                event.getObservedAt().plusSeconds(seconds),PageRequest.of(0,MAX_LIFECYCLE_CANDIDATES+1));
            if(candidates.size()>MAX_LIFECYCLE_CANDIDATES){
                out.put("correlationStatus","CANDIDATE_LIMIT_EXCEEDED");
            }else{
                var matching=new ArrayList<TelemetryEvent>();
                boolean incomplete=false;
                for(TelemetryEvent candidate:candidates){
                    JsonNode candidatePayload;
                    JsonNode start;
                    try{
                        candidatePayload=eventPayload(candidate);
                        start=operation(candidatePayload,candidate,"process_exec");
                        if(!start.path("process").isObject()){incomplete=true;continue;}
                    }
                    catch(NodeFailure ex){incomplete=true;continue;}
                    ObjectNode identity=mapper.createObjectNode();
                    processIdentity(start,start.path("process"),identity);
                    if(!identity.has("execId")||!candidatePayload.path("node_name").isTextual()
                        ||candidatePayload.path("node_name").textValue().isBlank()){
                        incomplete=true;
                        continue;
                    }
                    if(out.path("execId").asText().equals(identity.path("execId").asText())
                        &&out.path("hostName").asText().equals(candidatePayload.path("node_name").asText()))
                        matching.add(candidate);
                }
                if(incomplete) out.put("correlationStatus","INCOMPLETE_CANDIDATES");
                else if(matching.size()>1) out.put("correlationStatus","AMBIGUOUS");
                else if(matching.isEmpty()) out.put("correlationStatus","START_UNAVAILABLE");
                else correlateLifecycle(out,matching.get(0),exitTime,seconds);
            }
        }
        out.put("analysisStatus",out.path("correlationStatus").asText().startsWith("MATCHED")?"PARTIAL":"INSUFFICIENT_EVIDENCE");
        return new Step("PARTIAL","next",null,out);
    }

    private void correlateLifecycle(ObjectNode out,TelemetryEvent start,Instant exitTime,int seconds){
        JsonNode payload=eventPayload(start);
        JsonNode exec=operation(payload,start,"process_exec");
        Instant startTime=timestamp(exec.path("process").path("start_time"));
        if(startTime==null) startTime=timestamp(payload.path("time"));
        if(startTime!=null&&exitTime!=null){
            Duration duration=Duration.between(startTime,exitTime);
            if(duration.isNegative()||duration.compareTo(Duration.ofSeconds(seconds))>0){
                out.put("correlationStatus","INCONSISTENT_TIMESTAMPS");
                return;
            }
            out.put("durationMillis",duration.toMillis());
        }
        out.put("correlationStatus",startTime!=null&&exitTime!=null?"MATCHED":"MATCHED_IDENTITY_TIME_UNKNOWN");
        if(start.getId()!=null) out.put("startTelemetryEventId",start.getId());
        if(startTime!=null) out.put("startTimestamp",startTime.toString());
    }

    private Instant timestamp(JsonNode value){
        if(!value.isTextual()||value.textValue().isBlank()) return null;
        try{return Instant.parse(value.textValue());}
        catch(DateTimeParseException ex){return null;}
    }

    private ObjectNode networkOutput(TelemetryEvent event,JsonNode payload,JsonNode connection){
        ObjectNode out=evidence(event,payload);
        JsonNode address=connection.path("sock").path("addr");
        copyString(address,"ip","destinationAddress",out);
        JsonNode port=address.path("port");
        if(port.isIntegralNumber()&&port.canConvertToInt()&&port.intValue()>0&&port.intValue()<=65535)
            out.put("destinationPort",port.intValue());
        copyString(connection,"protocol","protocol",out);
        processIdentity(connection,connection.path("process"),out);
        Integer number=out.has("destinationPort")?out.get("destinationPort").intValue():null;
        addAssessment(out,"networkRule",DetectionEngine.assessNetworkPort(number));
        return out;
    }

    private Step privilege(TelemetryEvent event){
        JsonNode payload=eventPayload(event);
        JsonNode operation=operation(payload,event,"process_exec");
        JsonNode process=operation.path("process");
        if(!process.isObject()) throw new NodeFailure("FAILED","Process details are unavailable in the recorded event.");
        ObjectNode out=evidence(event,payload);
        processIdentity(operation,process,out);
        JsonNode credentials=process.path("process_credentials");
        copyCredential(credentials,"uid",out);
        copyCredential(credentials,"euid",out);
        copyCredential(credentials,"gid",out);
        copyCredential(credentials,"egid",out);
        if(!out.has("euid")) copyCredential(process,"uid","euid",out);
        out.put("privilegeTransition","UNKNOWN");
        String account=out.path("uid").asText("");
        if(account.isBlank()){
            out.put("baselineStatus","IDENTITY_UNAVAILABLE");
        }else{
            var baseline=privileges.findByAccount(account);
            if(baseline.isEmpty()||!baseline.get().isActive()){
                out.put("baselineStatus","ACTIVE_BASELINE_UNAVAILABLE");
            }else{
                var b=baseline.get();
                boolean hostCheck=b.getAllowedHosts()!=null&&!b.getAllowedHosts().isBlank();
                boolean executableCheck=b.getAllowedExecutables()!=null&&!b.getAllowedExecutables().isBlank();
                boolean hostAvailable=out.has("hostName"),executableAvailable=out.has("executable");
                boolean hostViolation=hostCheck&&hostAvailable&&DetectionEngine.outsideList(b.getAllowedHosts(),out.path("hostName").asText());
                boolean executableViolation=executableCheck&&executableAvailable&&DetectionEngine.outsideList(b.getAllowedExecutables(),out.path("executable").asText());
                boolean sufficient=(hostCheck||executableCheck)&&(!hostCheck||hostAvailable)&&(!executableCheck||executableAvailable);
                var findings=out.putArray("findings");
                if(hostViolation) findings.add("Observed host is outside the configured account baseline.");
                if(executableViolation) findings.add("Observed executable is outside the configured account baseline.");
                if(hostViolation||executableViolation||sufficient) out.put("policyViolation",hostViolation||executableViolation);
                out.put("baselineStatus",sufficient?"CHECKED":"INCOMPLETE");
            }
        }
        out.put("analysisStatus",out.has("policyViolation")?"PARTIAL":"INSUFFICIENT_EVIDENCE");
        return new Step("PARTIAL","next",null,out);
    }

    private Step evaluateRule(JsonNode config,TelemetryEvent event){
        JsonNode payload=eventPayload(event);
        String selected=config.path("rule").asText();
        ObjectNode out=evidence(event,payload);
        DetectionEngine.Assessment assessment;
        if(selected.equals("Runtime executable heuristic")){
            JsonNode process=operation(payload,event,"process_exec");
            JsonNode proc=process.path("process");
            if(!proc.isObject()) throw new NodeFailure("FAILED","Process details are unavailable in the recorded event.");
            processIdentity(process,proc,out);
            assessment=DetectionEngine.assessRuntimeExecutable(out.path("executable").asText(null));
            out.put("ruleDescription","Executable contains 'nc ' or 'powershell', or ends in /bash or \\bash (case insensitive).");
        }else if(selected.equals("Network port heuristic")){
            JsonNode connection=operation(payload,event,"process_connect");
            out=networkOutput(event,payload,connection);
            assessment=DetectionEngine.assessNetworkPort(out.has("destinationPort")?out.get("destinationPort").intValue():null);
            out.put("ruleDescription","Destination port is 23, 1337, 3389 or 4444.");
        }else throw new NodeFailure("FAILED","Unsupported detection rule.");
        out.put("ruleName",selected);
        addAssessment(out,"rule",assessment);
        if(assessment==DetectionEngine.Assessment.MATCH) out.put("severity","HIGH");
        out.put("analysisStatus",assessment==DetectionEngine.Assessment.INSUFFICIENT_EVIDENCE?"INSUFFICIENT_EVIDENCE":"PARTIAL");
        return new Step("PARTIAL","next",null,out);
    }

    private JsonNode operation(JsonNode payload,TelemetryEvent event,String type){
        if(!type.equals(event.getEventType())) throw new NodeFailure("FAILED","This analysis requires a "+type+" event.");
        JsonNode result=payload.path(type);
        if(result.isMissingNode()) result=payload.path("event").path(type);
        if(!result.isObject()) throw new NodeFailure("FAILED","Recorded event details are unavailable.");
        return result;
    }

    private ObjectNode evidence(TelemetryEvent event,JsonNode payload){
        ObjectNode out=mapper.createObjectNode().put("telemetryEventId",event.getId())
            .put("recordedAt",event.getObservedAt().toString()).put("provenance","TETRAGON_API_LABEL");
        copyString(payload,"node_name","hostName",out);
        if(event.getSource()!=null) out.put("source",event.getSource());
        if(event.getSourceId()!=null) out.put("sourceId",event.getSourceId());
        return out;
    }

    private void processIdentity(JsonNode operation,JsonNode process,ObjectNode out){
        copyString(process,"exec_id","execId",out);
        if(!out.has("execId")) copyString(operation,"exec_id","execId",out);
        copyString(process,"binary","executable",out);
        if(process.path("pid").isIntegralNumber()&&process.path("pid").canConvertToLong())
            out.put("processId",process.path("pid").longValue());
    }

    private void addAssessment(ObjectNode out,String name,DetectionEngine.Assessment assessment){
        out.put(name+"Status",assessment.name());
        if(assessment!=DetectionEngine.Assessment.INSUFFICIENT_EVIDENCE)
            out.put(name+"Matched",assessment==DetectionEngine.Assessment.MATCH);
    }

    private Step branch(JsonNode config,ObjectNode context){
        String field=config.path("left").asText();
        if(!BRANCH_FIELDS.contains(field)) throw new NodeFailure("FAILED","Branch field is not a supported workflow output.");
        JsonNode input=context.path(field);
        String expected=config.path("value").asText(),operator=config.path("operator").asText();
        boolean available=input.isValueNode()&&!input.isNull()&&!input.asText().isBlank();
        boolean matched;
        if(operator.equals("Exists")) matched=available;
        else{
            if(!available) throw new NodeFailure("FAILED","Branch input is unavailable.");
            String actual=input.asText();
            matched=switch(operator){
                case "Equals" -> actual.equals(expected);
                case "Not Equals" -> !actual.equals(expected);
                case "Contains" -> actual.contains(expected);
                case "Greater Than","Less Than" -> compareNumbers(actual,expected,operator);
                default -> throw new NodeFailure("FAILED","Unsupported branch operator.");
            };
        }
        return new Step("SUCCEEDED",matched?"true":"false",null,mapper.createObjectNode().put("matched",matched));
    }

    private boolean compareNumbers(String left,String right,String operator){
        try{
            int comparison=new BigDecimal(left).compareTo(new BigDecimal(right));
            return operator.equals("Greater Than")?comparison>0:comparison<0;
        }catch(NumberFormatException ex){
            throw new NodeFailure("FAILED","Numeric branch comparison requires numeric values.");
        }
    }
    private void copyCredential(JsonNode from,String field,ObjectNode output){
        copyCredential(from,field,field,output);
    }
    private void copyCredential(JsonNode from,String field,String target,ObjectNode output){
        JsonNode value=from.path(field);
        if(!value.isTextual()&&!value.isIntegralNumber()) return;
        String text=value.asText();
        if(!text.matches("0|[1-9][0-9]{0,9}")) return;
        if(Long.parseLong(text)<=4294967295L) output.put(target,text);
    }
    private void copyString(JsonNode from,String source,String target,ObjectNode output){
        JsonNode value=from.path(source);
        if(value.isTextual()&&!value.textValue().isBlank()) output.put(target,value.textValue());
    }
    private boolean matches(String filter,String actual){return filter.isBlank()||filter.equals(actual);}
    private JsonNode eventPayload(TelemetryEvent event){
        if(event.getPayloadJson()==null) throw new NodeFailure("FAILED","Recorded telemetry payload is unavailable.");
        try{
            JsonNode payload=mapper.readTree(event.getPayloadJson());
            if(payload==null||!payload.isObject()) throw new NodeFailure("FAILED","Recorded telemetry payload is unavailable.");
            return payload;
        }catch(JsonProcessingException ex){
            throw new NodeFailure("FAILED","Recorded telemetry payload is incomplete or invalid.");
        }
    }
    public record Step(String status,String port,String terminalStatus,ObjectNode output){}
    public static class NodeFailure extends RuntimeException {
        private final String status;
        public NodeFailure(String status,String message){super(message);this.status=status;}
        public String status(){return status;}
    }
}
