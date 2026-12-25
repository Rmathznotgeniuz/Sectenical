package com.sectenical.workflow;

import com.sectenical.audit.AuditLogRepository;
import com.sectenical.telemetry.TelemetryEvent;
import com.sectenical.telemetry.TelemetryEventRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class WorkflowExecutionControlTest {
    private static final String GRAPH="""
        {"nodes":[
          {"id":"start","type":"Tetragon Event Trigger","label":"Trigger","x":10,"y":10,"config":{"eventType":"process_exec"}},
          {"id":"end","type":"End","label":"End","x":200,"y":10,"config":{"completionStatus":"Success"}}
        ],"connections":[{"source":"start","target":"end","output":"next"}]}
        """;
    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry){
        byte[] key=new byte[32];new java.security.SecureRandom().nextBytes(key);
        registry.add("SECTENICAL_WORKFLOW_ENCRYPTION_KEY",()->Base64.getEncoder().encodeToString(key));
        if(System.getenv("SECTENICAL_TEST_POSTGRES_SCHEMA")==null)
            registry.add("spring.datasource.url",()->"jdbc:h2:mem:workflow_control;MODE=PostgreSQL;DB_CLOSE_DELAY=-1");
    }

    @Autowired WorkflowIntegrityService integrity;
    @Autowired WorkflowExecutionService service;
    @Autowired WorkflowExecutionRepository executions;
    @Autowired WorkflowNodeExecutionRepository history;
    @Autowired TelemetryEventRepository telemetry;
    @Autowired AuditLogRepository audit;
    @Autowired JdbcTemplate jdbc;
    @Autowired MockMvc mvc;
    @MockitoSpyBean WorkflowNodeProcessor processor;

    private record Fixture(Long workflowId,Long eventId){}
    private Fixture fixture(){
        return fixture(GRAPH);
    }
    private Fixture fixture(String graph){
        String suffix=UUID.randomUUID().toString();
        Workflow workflow=integrity.registerDesigner("control-"+suffix,"owner","",graph,"admin");
        integrity.approve(workflow.getId(),"admin");
        TelemetryEvent event=telemetry.saveAndFlush(new TelemetryEvent("TETRAGON:agent","control-"+suffix,
            "process_exec","{\"process_exec\":{\"process\":{\"exec_id\":\"abc\"}}}","test"));
        return new Fixture(workflow.getId(),event.getId());
    }

    @Test
    void timedOutAnalysisDoesNotPersistLateEvidence() throws Exception {
        String graph="""
            {"nodes":[
              {"id":"start","type":"Tetragon Event Trigger","label":"Start","x":10,"y":10,"config":{"eventType":"process_exec"}},
              {"id":"analysis","type":"Process Ancestry Analysis","label":"Analysis","x":20,"y":10,"config":{"source":"Embedded parent"}},
              {"id":"end","type":"End","label":"End","x":30,"y":10,"config":{"completionStatus":"Success"}}
            ],"connections":[{"source":"start","target":"analysis"},{"source":"analysis","target":"end"}]}
            """;
        Fixture fixture=fixture(graph);
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        doAnswer(invocation->{
            entered.countDown();
            if(!release.await(20,TimeUnit.SECONDS)) throw new IllegalStateException("Test timed out.");
            return invocation.callRealMethod();
        }).when(processor).execute(eq("Process Ancestry Analysis"),any(),any(),any());
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            Future<WorkflowExecution> future=start(executor,fixture);
            assertTrue(entered.await(15,TimeUnit.SECONDS));
            Long id=running(fixture).getId();
            jdbc.update("update workflow_executions set deadline_at=? where id=?",
                LocalDateTime.ofInstant(Instant.now().minusSeconds(1),ZoneOffset.UTC),id);
            service.expireOverdueExecutions();
            release.countDown();
            assertEquals("TIMED_OUT",future.get(15,TimeUnit.SECONDS).getStatus());
            var analysis=history.findByWorkflowExecutionIdOrderById(id).get(1);
            assertEquals("TIMED_OUT",analysis.getStatus());
            assertNull(analysis.getOutputJson());
        }finally{release.countDown();executor.shutdownNow();}
    }
    private Future<WorkflowExecution> start(ExecutorService executor,Fixture fixture){
        return executor.submit(()->{
            SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                "operator","",List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));
            try{return service.runOnTelemetry(fixture.workflowId(),fixture.eventId());}
            finally{SecurityContextHolder.clearContext();}
        });
    }
    private void pauseTrigger(CountDownLatch entered,CountDownLatch release){
        doAnswer(invocation->{
            entered.countDown();
            if(!release.await(20,TimeUnit.SECONDS)) throw new IllegalStateException("Test timed out.");
            return invocation.callRealMethod();
        }).when(processor).execute(eq("Tetragon Event Trigger"),any(),any(),any());
    }
    private WorkflowExecution running(Fixture fixture){
        return executions.findByWorkflowIdAndTriggerEventId(fixture.workflowId(),fixture.eventId()).orElseThrow();
    }

    @Test
    void cancellationIsCommittedWhileNodeIsRunningAndRequiresAdminAndCsrf() throws Exception {
        Fixture fixture=fixture();
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        pauseTrigger(entered,release);
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            Future<WorkflowExecution> future=start(executor,fixture);
            assertTrue(entered.await(15,TimeUnit.SECONDS));
            WorkflowExecution execution=running(fixture);
            assertEquals("RUNNING",execution.getStatus());
            assertEquals("RUNNING",history.findByWorkflowExecutionIdOrderById(execution.getId()).get(0).getStatus());
            String path="/workflows/executions/"+execution.getId()+"/cancel";
            mvc.perform(post(path).with(user("analyst").roles("SECURITY_ANALYST")).with(csrf())).andExpect(status().isForbidden());
            mvc.perform(post(path).with(user("admin").roles("ADMIN"))).andExpect(status().isForbidden());
            mvc.perform(post(path).with(user("admin").roles("ADMIN")).with(csrf())).andExpect(status().isOk());
            assertEquals("CANCELLED",running(fixture).getStatus());
            assertEquals("CANCELLED",history.findByWorkflowExecutionIdOrderById(execution.getId()).get(0).getStatus());
            release.countDown();
            assertEquals("CANCELLED",future.get(15,TimeUnit.SECONDS).getStatus());
            assertNull(history.findByWorkflowExecutionIdOrderById(execution.getId()).get(0).getOutputJson());
            assertTrue(audit.findTop100ByOrderByCreatedAtDesc().stream().anyMatch(a->a.getActor().equals("admin")
                && a.getAction().equals("WORKFLOW_EXECUTION_FINISHED") && a.getDetail().contains("execution "+execution.getId()+" status CANCELLED")));
            mvc.perform(post(path).with(user("admin").roles("ADMIN")).with(csrf())).andExpect(status().isConflict());
        }finally{release.countDown();executor.shutdownNow();}
    }

    @Test
    void expiredRunningNodeIsTimedOutAndLateResultIsIgnored() throws Exception {
        Fixture fixture=fixture();
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        pauseTrigger(entered,release);
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            Future<WorkflowExecution> future=start(executor,fixture);
            assertTrue(entered.await(15,TimeUnit.SECONDS));
            Long id=running(fixture).getId();
            jdbc.update("update workflow_executions set deadline_at=? where id=?",
                LocalDateTime.ofInstant(Instant.now().minusSeconds(1),ZoneOffset.UTC),id);
            service.expireOverdueExecutions();
            assertEquals("TIMED_OUT",running(fixture).getStatus());
            assertEquals("TIMED_OUT",history.findByWorkflowExecutionIdOrderById(id).get(0).getStatus());
            release.countDown();
            assertEquals("TIMED_OUT",future.get(15,TimeUnit.SECONDS).getStatus());
            assertNull(history.findByWorkflowExecutionIdOrderById(id).get(0).getOutputJson());
        }finally{release.countDown();executor.shutdownNow();}
    }

    @Test
    void lateCompletionIsTimedOutWithoutWaitingForScheduler() throws Exception {
        Fixture fixture=fixture();
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        pauseTrigger(entered,release);
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            Future<WorkflowExecution> future=start(executor,fixture);
            assertTrue(entered.await(15,TimeUnit.SECONDS));
            Long id=running(fixture).getId();
            jdbc.update("update workflow_executions set deadline_at=? where id=?",
                LocalDateTime.ofInstant(Instant.now().minusSeconds(1),ZoneOffset.UTC),id);
            release.countDown();
            assertEquals("TIMED_OUT",future.get(15,TimeUnit.SECONDS).getStatus());
            assertEquals("TIMED_OUT",history.findByWorkflowExecutionIdOrderById(id).get(0).getStatus());
        }finally{release.countDown();executor.shutdownNow();}
    }

    @Test
    void cancellationDoesNotOverrideAnExpiredDeadline() throws Exception {
        Fixture fixture=fixture();
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        pauseTrigger(entered,release);
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            Future<WorkflowExecution> future=start(executor,fixture);
            assertTrue(entered.await(15,TimeUnit.SECONDS));
            Long id=running(fixture).getId();
            jdbc.update("update workflow_executions set deadline_at=? where id=?",
                LocalDateTime.ofInstant(Instant.now().minusSeconds(1),ZoneOffset.UTC),id);
            mvc.perform(post("/workflows/executions/"+id+"/cancel").with(user("admin").roles("ADMIN")).with(csrf()))
                .andExpect(status().isConflict());
            release.countDown();
            assertEquals("TIMED_OUT",future.get(15,TimeUnit.SECONDS).getStatus());
            assertEquals("TIMED_OUT",history.findByWorkflowExecutionIdOrderById(id).get(0).getStatus());
        }finally{release.countDown();executor.shutdownNow();}
    }

    @Test
    void changingApprovedDefinitionDuringNodeStopsTheRun() throws Exception {
        Fixture fixture=fixture();
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        pauseTrigger(entered,release);
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            Future<WorkflowExecution> future=start(executor,fixture);
            assertTrue(entered.await(15,TimeUnit.SECONDS));
            Workflow workflow=integrity.findById(fixture.workflowId());
            integrity.saveDesignerDefinition(workflow.getId(),workflow.getName(),"","owner",
                GRAPH.replace("\"label\":\"Trigger\"","\"label\":\"Changed\""),"admin");
            release.countDown();
            WorkflowExecution result=future.get(15,TimeUnit.SECONDS);
            assertEquals("FAILED",result.getStatus());
            assertEquals("FAILED",history.findByWorkflowExecutionIdOrderById(result.getId()).get(0).getStatus());
        }finally{release.countDown();executor.shutdownNow();}
    }

    @Test
    void changingTelemetryDuringNodeStopsTheRun() throws Exception {
        Fixture fixture=fixture();
        CountDownLatch entered=new CountDownLatch(1),release=new CountDownLatch(1);
        pauseTrigger(entered,release);
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            Future<WorkflowExecution> future=start(executor,fixture);
            assertTrue(entered.await(15,TimeUnit.SECONDS));
            jdbc.update("update telemetry_events set payload_json=? where id=?","{\"process_exec\":{}}",fixture.eventId());
            release.countDown();
            WorkflowExecution result=future.get(15,TimeUnit.SECONDS);
            assertEquals("FAILED",result.getStatus());
            var node=history.findByWorkflowExecutionIdOrderById(result.getId()).get(0);
            assertEquals("FAILED",node.getStatus());
            assertNull(node.getOutputJson());
        }finally{release.countDown();executor.shutdownNow();}
    }

    @Test
    void unexpectedProcessorFailureIsRecordedWithoutLeakingItsMessage() throws Exception {
        Fixture fixture=fixture();
        doThrow(new IllegalStateException("private-value")).when(processor)
            .execute(eq("Tetragon Event Trigger"),any(),any(),any());
        ExecutorService executor=Executors.newSingleThreadExecutor();
        try{
            WorkflowExecution result=start(executor,fixture).get(15,TimeUnit.SECONDS);
            assertEquals("FAILED",result.getStatus());
            var row=history.findByWorkflowExecutionIdOrderById(result.getId()).get(0);
            assertEquals("FAILED",row.getStatus());
            assertFalse(row.getErrorMessage().contains("private-value"));
        }finally{executor.shutdownNow();}
    }
}
