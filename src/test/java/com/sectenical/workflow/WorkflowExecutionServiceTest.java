package com.sectenical.workflow;

import com.sectenical.telemetry.TelemetryEvent;
import com.sectenical.telemetry.TelemetryEventRepository;
import com.sectenical.privilege.PrivilegeBaseline;
import com.sectenical.privilege.PrivilegeBaselineRepository;
import com.sectenical.incident.SecurityIncidentRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class WorkflowExecutionServiceTest {
    @DynamicPropertySource
    static void workflowKey(DynamicPropertyRegistry registry){
        byte[] key=new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        registry.add("SECTENICAL_WORKFLOW_ENCRYPTION_KEY",()->Base64.getEncoder().encodeToString(key));
        if(System.getenv("SECTENICAL_TEST_POSTGRES_SCHEMA")==null)
            registry.add("spring.datasource.url",()->"jdbc:h2:mem:workflow_execution_service;MODE=PostgreSQL;DB_CLOSE_DELAY=-1");
    }

    private static final String GRAPH="""
        {"nodes":[
          {"id":"start","type":"Tetragon Event Trigger","label":"Trigger","x":10,"y":10,"config":{"eventType":"process_exec","source":"agent"}},
          {"id":"analysis","type":"Process Execution Analysis","label":"Analysis","x":200,"y":10,"config":{"inspectInterpreter":"Yes","inspectTemporaryPath":"Yes"}},
          {"id":"branch","type":"Conditional Branch","label":"Branch","x":400,"y":10,"config":{"conditionName":"observed","left":"hasObservations","operator":"Equals","value":"true"}},
          {"id":"yes","type":"End","label":"Yes","x":600,"y":10,"config":{"completionStatus":"Success"}},
          {"id":"no","type":"End","label":"No","x":600,"y":200,"config":{"completionStatus":"Success"}}
        ],"connections":[
          {"source":"start","target":"analysis","output":"next"},
          {"source":"analysis","target":"branch","output":"next"},
          {"source":"branch","target":"yes","output":"true"},
          {"source":"branch","target":"no","output":"false"}
        ]}
        """;
    @Autowired WorkflowIntegrityService integrity;
    @Autowired WorkflowExecutionService service;
    @Autowired WorkflowNodeExecutionRepository history;
    @Autowired TelemetryEventRepository telemetry;
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;
    @Autowired PrivilegeBaselineRepository baselines;
    @Autowired SecurityIncidentRepository incidents;

    private Workflow workflow(String name,String definition){
        Workflow workflow=integrity.registerDesigner(name+"-"+java.util.UUID.randomUUID(),"owner","",definition,"admin");
        return integrity.approve(workflow.getId(),"admin");
    }
    private TelemetryEvent event(String sourceId,String binary){
        String payload="{\"node_name\":\"host\",\"process_exec\":{\"process\":{\"exec_id\":\"real-exec\",\"pid\":17,\"binary\":\""+binary+"\"}}}";
        return telemetry.saveAndFlush(new TelemetryEvent("TETRAGON:agent",sourceId+"-"+java.util.UUID.randomUUID(),"process_exec",payload,"process execution"));
    }

    @Test
    @WithMockUser(username="operator",roles="ADMIN")
    void executesRealRecordedDataBranchesAndPersistsHistory() throws Exception {
        Workflow workflow=workflow("execution-branches",GRAPH);
        TelemetryEvent suspicious=event("branch-1","/tmp/bash");
        WorkflowExecution yes=service.runOnTelemetry(workflow.getId(),suspicious.getId());
        assertEquals("PARTIAL",yes.getStatus());
        assertEquals("operator",yes.getInitiatedBy());
        assertEquals(suspicious.getId(),yes.getTriggerEventId());
        assertEquals(workflow.getApprovedSha256(),yes.getDefinitionHash());
        var yesHistory=history.findByWorkflowExecutionIdOrderById(yes.getId());
        assertEquals(List.of("start","analysis","branch","yes"),yesHistory.stream().map(WorkflowNodeExecution::getNodeId).toList());
        assertTrue(yesHistory.get(1).getOutputJson().contains("real-exec"));
        assertTrue(yesHistory.get(1).getOutputJson().contains("PARTIAL"));
        var context=mapper.readTree(yes.getContextJson());
        assertTrue(context.path("processId").isIntegralNumber());
        assertTrue(context.path("hasObservations").isBoolean());
        assertThrows(IllegalArgumentException.class,()->service.runOnTelemetry(workflow.getId(),suspicious.getId()));

        TelemetryEvent ordinary=event("branch-2","/usr/bin/date");
        WorkflowExecution no=service.runOnTelemetry(workflow.getId(),ordinary.getId());
        assertEquals(List.of("start","analysis","branch","no"),
            history.findByWorkflowExecutionIdOrderById(no.getId()).stream().map(WorkflowNodeExecution::getNodeId).toList());
    }

    @Test
    @WithMockUser(roles="ADMIN")
    void mismatchAndUnsupportedOperationsDoNotReportSuccess(){
        Workflow mismatch=workflow("execution-mismatch",GRAPH.replace("\"source\":\"agent\"","\"source\":\"other\""));
        WorkflowExecution notMatched=service.runOnTelemetry(mismatch.getId(),event("mismatch","/bin/sh").getId());
        assertEquals("NOT_MATCHED",notMatched.getStatus());
        assertEquals(1,history.findByWorkflowExecutionIdOrderById(notMatched.getId()).size());

        String unsupported=GRAPH.replace("\"type\":\"Process Execution Analysis\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"inspectInterpreter\":\"Yes\",\"inspectTemporaryPath\":\"Yes\"}",
            "\"type\":\"Execute Process\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"executablePath\":\"/bin/sh\",\"timeout\":\"10\",\"runAs\":\"nobody\",\"exitCodes\":\"0\"}");
        Workflow unsupportedWorkflow=workflow("execution-unsupported",unsupported);
        WorkflowExecution result=service.runOnTelemetry(unsupportedWorkflow.getId(),event("unsupported","/bin/sh").getId());
        assertEquals("NOT_CONFIGURED",result.getStatus());
        var rows=history.findByWorkflowExecutionIdOrderById(result.getId());
        assertEquals(List.of("start","analysis"),rows.stream().map(WorkflowNodeExecution::getNodeId).toList());
        assertEquals("NOT_CONFIGURED",rows.get(1).getStatus());
    }

    @Test
    @WithMockUser(roles="ADMIN")
    void rejectsUnapprovedChangedAndUnknownSourceRecords(){
        Workflow draft=integrity.registerDesigner("execution-draft-"+java.util.UUID.randomUUID(),"owner","",GRAPH,"admin");
        TelemetryEvent event=event("draft","/bin/sh");
        assertThrows(IllegalArgumentException.class,()->service.runOnTelemetry(draft.getId(),event.getId()));
        Workflow approved=integrity.approve(draft.getId(),"admin");
        TelemetryEvent unknown=telemetry.saveAndFlush(new TelemetryEvent("UNKNOWN","unknown-"+java.util.UUID.randomUUID(),"process_exec","{}","unknown"));
        assertThrows(IllegalArgumentException.class,()->service.runOnTelemetry(approved.getId(),unknown.getId()));
        integrity.saveDesignerDefinition(approved.getId(),approved.getName(),"","owner",
            GRAPH.replace("\"label\":\"Trigger\"","\"label\":\"Modified trigger\""),"admin");
        assertThrows(IllegalArgumentException.class,()->service.runOnTelemetry(approved.getId(),event.getId()));
    }

    @Test
    @WithMockUser(roles="ADMIN")
    void missingEvidenceDoesNotTakeTheNoObservationsBranch(){
        Workflow workflow=workflow("execution-missing-evidence",GRAPH);
        TelemetryEvent event=telemetry.saveAndFlush(new TelemetryEvent("TETRAGON:agent","missing-evidence-"+java.util.UUID.randomUUID(),
            "process_exec","{\"process_exec\":{\"process\":{\"exec_id\":\"partial\"}}}","partial"));
        WorkflowExecution execution=service.runOnTelemetry(workflow.getId(),event.getId());
        assertEquals("FAILED",execution.getStatus());
        var rows=history.findByWorkflowExecutionIdOrderById(execution.getId());
        assertTrue(rows.get(1).getOutputJson().contains("INSUFFICIENT_EVIDENCE"));
        assertEquals("branch",rows.get(2).getNodeId());
        assertEquals("FAILED",rows.get(2).getStatus());
    }

    @Test
    @WithMockUser(username="operator",roles="ADMIN")
    void networkAnalysisPersistsStructuredEvidenceAndDrivesBranch() throws Exception {
        String graph=GRAPH.replace("process_exec","process_connect")
            .replace("\"type\":\"Process Execution Analysis\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"inspectInterpreter\":\"Yes\",\"inspectTemporaryPath\":\"Yes\"}",
                "\"type\":\"Network Connection Analysis\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"source\":\"Recorded connection\"}")
            .replace("hasObservations","networkRuleMatched");
        Workflow workflow=workflow("network-analysis",graph);
        TelemetryEvent event=telemetry.saveAndFlush(new TelemetryEvent("TETRAGON:agent","network-"+java.util.UUID.randomUUID(),
            "process_connect","{\"node_name\":\"host\",\"process_connect\":{\"process\":{\"exec_id\":\"network-exec\"},\"sock\":{\"addr\":{\"ip\":\"192.0.2.1\",\"port\":4444}}}}","network"));
        WorkflowExecution execution=service.runOnTelemetry(workflow.getId(),event.getId());
        assertEquals("PARTIAL",execution.getStatus());
        assertEquals(List.of("start","analysis","branch","yes"),
            history.findByWorkflowExecutionIdOrderById(execution.getId()).stream().map(WorkflowNodeExecution::getNodeId).toList());
        var context=mapper.readTree(execution.getContextJson());
        assertEquals("network-exec",context.path("networkAnalysis").path("execId").asText());
        assertEquals(4444,context.path("networkAnalysis").path("destinationPort").asInt());
        assertTrue(context.path("networkRuleMatched").asBoolean());
    }

    @Test
    @WithMockUser(username="operator",roles="ADMIN")
    void ancestryPrivilegeAndRuleResultsPersistThroughExecution() throws Exception {
        String account=Long.toString(java.util.concurrent.ThreadLocalRandom.current().nextLong(1000000000L,4294967296L));
        baselines.saveAndFlush(new PrivilegeBaseline(account,"service","allowed-host","/usr/bin/date"));
        String graph="""
            {"nodes":[
              {"id":"start","type":"Tetragon Event Trigger","label":"Start","x":10,"y":10,"config":{"eventType":"process_exec"}},
              {"id":"ancestry","type":"Process Ancestry Analysis","label":"Ancestry","x":20,"y":10,"config":{"source":"Embedded parent"}},
              {"id":"privilege","type":"Privilege Analysis","label":"Privilege","x":30,"y":10,"config":{"identity":"Recorded UID"}},
              {"id":"rule","type":"Detection Rule Evaluation","label":"Rule","x":40,"y":10,"config":{"rule":"Runtime executable heuristic"}},
              {"id":"end","type":"End","label":"End","x":50,"y":10,"config":{"completionStatus":"Success"}}
            ],"connections":[
              {"source":"start","target":"ancestry"},{"source":"ancestry","target":"privilege"},
              {"source":"privilege","target":"rule"},{"source":"rule","target":"end"}]}
            """;
        Workflow workflow=workflow("security-analyses",graph);
        String payload="{\"node_name\":\"other-host\",\"process_exec\":{\"process\":{\"process_credentials\":{\"uid\":\""+account
            +"\"},\"exec_id\":\"child\",\"binary\":\"/bin/bash\"},\"parent\":{\"exec_id\":\"parent\"}}}";
        TelemetryEvent event=telemetry.saveAndFlush(new TelemetryEvent("TETRAGON:agent","analyses-"+java.util.UUID.randomUUID(),
            "process_exec",payload,"process"));
        long incidentsBefore=incidents.count();
        WorkflowExecution execution=service.runOnTelemetry(workflow.getId(),event.getId());
        assertEquals("PARTIAL",execution.getStatus());
        assertEquals(List.of("start","ancestry","privilege","rule","end"),
            history.findByWorkflowExecutionIdOrderById(execution.getId()).stream().map(WorkflowNodeExecution::getNodeId).toList());
        var context=mapper.readTree(execution.getContextJson());
        assertEquals("parent",context.path("processAncestry").path("parentProcess").path("execId").asText());
        assertTrue(context.path("privilegePolicyViolation").asBoolean());
        assertTrue(context.path("detectionRuleMatched").asBoolean());
        assertEquals(event.getId().longValue(),context.path("detectionRuleEvaluation").path("telemetryEventId").asLong());
        assertEquals(incidentsBefore,incidents.count());
    }

    @Test
    @WithMockUser(roles="ADMIN")
    void lifecycleCorrelationAndBranchArePersisted() throws Exception {
        String graph=GRAPH.replace("process_exec","process_exit").replace(",\"source\":\"agent\"","")
            .replace("\"type\":\"Process Execution Analysis\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"inspectInterpreter\":\"Yes\",\"inspectTemporaryPath\":\"Yes\"}",
                "\"type\":\"Process Lifecycle Analysis\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"correlationWindowSeconds\":\"60\"}")
            .replace("hasObservations","lifecycleStatus").replace("\"value\":\"true\"","\"value\":\"EXIT_RECORDED\"");
        Workflow workflow=workflow("lifecycle",graph);
        String source="TETRAGON:lifecycle-"+java.util.UUID.randomUUID();
        telemetry.saveAndFlush(new TelemetryEvent(source,"start-"+java.util.UUID.randomUUID(),"process_exec",
            "{\"node_name\":\"host\",\"process_exec\":{\"process\":{\"exec_id\":\"x\",\"start_time\":\"2025-01-01T00:00:00Z\"}}}","start"));
        TelemetryEvent exit=telemetry.saveAndFlush(new TelemetryEvent(source,"exit-"+java.util.UUID.randomUUID(),"process_exit",
            "{\"node_name\":\"host\",\"process_exit\":{\"time\":\"2025-01-01T00:00:05Z\",\"process\":{\"exec_id\":\"x\"}}}","exit"));
        WorkflowExecution execution=service.runOnTelemetry(workflow.getId(),exit.getId());
        assertEquals("PARTIAL",execution.getStatus());
        assertEquals(List.of("start","analysis","branch","yes"),
            history.findByWorkflowExecutionIdOrderById(execution.getId()).stream().map(WorkflowNodeExecution::getNodeId).toList());
        var result=mapper.readTree(execution.getContextJson()).path("processLifecycle");
        assertEquals("MATCHED",result.path("correlationStatus").asText());
        assertEquals(5000,result.path("durationMillis").asLong());
    }

    @Test
    @WithMockUser(roles="ADMIN")
    void missingNetworkEvidenceDoesNotTakeFalseBranch(){
        String graph=GRAPH.replace("process_exec","process_connect")
            .replace("\"type\":\"Process Execution Analysis\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"inspectInterpreter\":\"Yes\",\"inspectTemporaryPath\":\"Yes\"}",
                "\"type\":\"Network Connection Analysis\",\"label\":\"Analysis\",\"x\":200,\"y\":10,\"config\":{\"source\":\"Recorded connection\"}")
            .replace("hasObservations","networkRuleMatched");
        Workflow workflow=workflow("network-unknown",graph);
        TelemetryEvent event=telemetry.saveAndFlush(new TelemetryEvent("TETRAGON:agent","unknown-network-"+java.util.UUID.randomUUID(),
            "process_connect","{\"process_connect\":{\"sock\":{\"addr\":{\"ip\":\"192.0.2.1\"}}}}","network"));
        WorkflowExecution execution=service.runOnTelemetry(workflow.getId(),event.getId());
        assertEquals("FAILED",execution.getStatus());
        var rows=history.findByWorkflowExecutionIdOrderById(execution.getId());
        assertEquals(List.of("start","analysis","branch"),rows.stream().map(WorkflowNodeExecution::getNodeId).toList());
        assertTrue(rows.get(1).getOutputJson().contains("INSUFFICIENT_EVIDENCE"));
    }

    @Test
    @WithMockUser(roles="SECURITY_ANALYST")
    void serviceRequiresAdmin(){
        assertThrows(AccessDeniedException.class,()->service.runOnTelemetry(1L,1L));
    }

    @Test
    void endpointsRequireAdminAndCsrf() throws Exception {
        mvc.perform(post("/workflows/1/execute-telemetry").param("telemetryEventId","1")
            .with(user("analyst").roles("SECURITY_ANALYST")).with(csrf())).andExpect(status().isForbidden());
        mvc.perform(post("/workflows/1/execute-telemetry").param("telemetryEventId","1")
            .with(user("admin").roles("ADMIN"))).andExpect(status().isForbidden());
        mvc.perform(get("/workflows/executions/1/history")
            .with(user("analyst").roles("SECURITY_ANALYST"))).andExpect(status().isForbidden());
    }

    @Test
    void executionHistorySchemaIsReadable(){
        assertTrue(history.count()>=0);
    }
}
