package com.sectenical.workflow;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sectenical.privilege.PrivilegeBaseline;
import com.sectenical.privilege.PrivilegeBaselineRepository;
import com.sectenical.telemetry.TelemetryEvent;
import com.sectenical.telemetry.TelemetryEventRepository;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class WorkflowNodeProcessorTest {
    private final ObjectMapper mapper=new ObjectMapper();
    private final PrivilegeBaselineRepository baselines=mock(PrivilegeBaselineRepository.class);
    private final TelemetryEventRepository telemetry=mock(TelemetryEventRepository.class);
    private final WorkflowNodeProcessor processor=new WorkflowNodeProcessor(mapper,baselines,telemetry);

    private TelemetryEvent event(String type,String payload){
        return new TelemetryEvent("TETRAGON:agent","agent:event-1",type,payload,"test");
    }

    private JsonNode run(String type,String config,TelemetryEvent event) throws Exception {
        return processor.execute(type,mapper.readTree(config),event,mapper.createObjectNode()).output();
    }

    @Test
    void processUsesExistingHeuristicAndDoesNotTreatMissingBinaryAsClean() throws Exception {
        String config="{\"inspectInterpreter\":\"Yes\",\"inspectTemporaryPath\":\"Yes\"}";
        JsonNode matched=run("Process Execution Analysis",config,event("process_exec",
            "{\"node_name\":\"host\",\"process_exec\":{\"process\":{\"exec_id\":\"exec-1\",\"binary\":\"/tmp/bash\",\"uid\":0,\"arguments\":\"-c example\",\"cwd\":\"/tmp\"},\"parent\":{\"exec_id\":\"parent\"}}}"));
        assertEquals("MATCH",matched.path("runtimeRuleStatus").asText());
        assertTrue(matched.path("runtimeRuleMatched").asBoolean());
        assertEquals("exec-1",matched.path("execId").asText());
        assertEquals("TETRAGON_API_LABEL",matched.path("provenance").asText());
        assertEquals("0",matched.path("euid").asText());
        assertFalse(matched.has("uid"));
        assertEquals("-c example",matched.path("arguments").asText());
        assertEquals("/tmp",matched.path("workingDirectory").asText());
        assertEquals("parent",matched.path("parentProcess").path("execId").asText());
        JsonNode missing=run("Process Execution Analysis",config,event("process_exec",
            "{\"process_exec\":{\"process\":{\"binary\":42}}}"));
        assertEquals("INSUFFICIENT_EVIDENCE",missing.path("runtimeRuleStatus").asText());
        assertFalse(missing.has("runtimeRuleMatched"));
        assertFalse(missing.has("hasObservations"));
    }

    @Test
    void ancestryUsesOnlyEmbeddedParentAndRetainsExecutionIds() throws Exception {
        JsonNode output=run("Process Ancestry Analysis","{}",event("process_exec",
            "{\"node_name\":\"h\",\"process_exec\":{\"process\":{\"exec_id\":\"child\",\"pid\":42},"
                +"\"parent\":{\"exec_id\":\"parent\",\"binary\":\"/bin/bash\",\"pid\":1}}}"));
        assertEquals("EMBEDDED_PARENT",output.path("executionCorrelationStatus").asText());
        assertEquals("child",output.path("currentProcess").path("execId").asText());
        assertEquals("parent",output.path("parentProcess").path("execId").asText());
        assertEquals("MATCH",output.path("parentRuntimeRuleStatus").asText());
        assertFalse(output.has("rootProcess"));
        JsonNode missing=run("Process Ancestry Analysis","{}",event("process_exec",
            "{\"process_exec\":{\"process\":{\"pid\":42},\"parent\":{}}}"));
        assertEquals("PARENT_UNAVAILABLE",missing.path("executionCorrelationStatus").asText());
        assertEquals("INSUFFICIENT_EVIDENCE",missing.path("analysisStatus").asText());
    }

    @Test
    void networkDistinguishesMatchedNormalAndMissingPort() throws Exception {
        String prefix="{\"node_name\":\"h\",\"process_connect\":{\"process\":{\"exec_id\":\"same-exec\",\"pid\":9},"
            +"\"protocol\":\"tcp\",\"sock\":{\"addr\":{\"ip\":\"192.0.2.1\",\"port\":";
        JsonNode suspicious=run("Network Connection Analysis","{}",event("process_connect",prefix+"4444}}}}"));
        assertTrue(suspicious.path("networkRuleMatched").asBoolean());
        assertEquals("same-exec",suspicious.path("execId").asText());
        assertEquals("192.0.2.1",suspicious.path("destinationAddress").asText());
        assertEquals("agent:event-1",suspicious.path("sourceId").asText());
        assertFalse(suspicious.has("direction"));
        JsonNode normal=run("Network Connection Analysis","{}",event("process_connect",prefix+"443}}}}"));
        assertEquals("NO_MATCH",normal.path("networkRuleStatus").asText());
        assertFalse(normal.path("networkRuleMatched").asBoolean());
        JsonNode malformed=run("Network Connection Analysis","{}",event("process_connect",prefix+"\"4444\"}}}}"));
        assertEquals("INSUFFICIENT_EVIDENCE",malformed.path("networkRuleStatus").asText());
        assertFalse(malformed.has("networkRuleMatched"));
    }

    @Test
    void privilegeComparesOnlyObservedFieldsAgainstActiveAccountBaseline() throws Exception {
        when(baselines.findByAccount("1000")).thenReturn(Optional.of(
            new PrivilegeBaseline("1000","user","host-a","/usr/bin/date")));
        String config="{\"identity\":\"Recorded UID\"}";
        JsonNode violation=run("Privilege Analysis",config,event("process_exec",
            "{\"node_name\":\"host-b\",\"process_exec\":{\"process\":{\"process_credentials\":{\"uid\":1000},\"binary\":\"/usr/bin/date\",\"exec_id\":\"x\"}}}"));
        assertTrue(violation.path("policyViolation").asBoolean());
        assertEquals("UNKNOWN",violation.path("privilegeTransition").asText());
        JsonNode allowed=run("Privilege Analysis",config,event("process_exec",
            "{\"node_name\":\"host-a\",\"process_exec\":{\"process\":{\"process_credentials\":{\"uid\":1000},\"binary\":\"/usr/bin/date\"}}}"));
        assertFalse(allowed.path("policyViolation").asBoolean());
        assertEquals("CHECKED",allowed.path("baselineStatus").asText());
        JsonNode missing=run("Privilege Analysis",config,event("process_exec",
            "{\"process_exec\":{\"process\":{\"process_credentials\":{\"uid\":1000},\"binary\":\"/usr/bin/date\"}}}"));
        assertFalse(missing.has("policyViolation"));
        assertEquals("INCOMPLETE",missing.path("baselineStatus").asText());
        JsonNode unknown=run("Privilege Analysis",config,event("process_exec",
            "{\"process_exec\":{\"process\":{\"process_credentials\":{\"uid\":999}}}}"));
        assertFalse(unknown.has("policyViolation"));
        assertEquals("ACTIVE_BASELINE_UNAVAILABLE",unknown.path("baselineStatus").asText());
        JsonNode invalid=run("Privilege Analysis",config,event("process_exec",
            "{\"process_exec\":{\"process\":{\"uid\":\"service-name\"}}}"));
        assertEquals("IDENTITY_UNAVAILABLE",invalid.path("baselineStatus").asText());
        assertFalse(invalid.has("uid"));
        JsonNode effective=run("Privilege Analysis",config,event("process_exec",
            "{\"process_exec\":{\"process\":{\"uid\":0}}}"));
        assertEquals("0",effective.path("euid").asText());
        assertFalse(effective.has("uid"));
        assertEquals("IDENTITY_UNAVAILABLE",effective.path("baselineStatus").asText());
    }

    @Test
    void detectionEvaluationIsExplainableAndDoesNotInventMissingResults() throws Exception {
        String config="{\"rule\":\"Network port heuristic\"}";
        JsonNode match=run("Detection Rule Evaluation",config,event("process_connect",
            "{\"process_connect\":{\"sock\":{\"addr\":{\"port\":23}}}}"));
        assertEquals("MATCH",match.path("ruleStatus").asText());
        assertTrue(match.path("ruleMatched").asBoolean());
        assertTrue(match.path("ruleDescription").asText().contains("23"));
        JsonNode noMatch=run("Detection Rule Evaluation",config,event("process_connect",
            "{\"process_connect\":{\"sock\":{\"addr\":{\"port\":443}}}}"));
        assertEquals("NO_MATCH",noMatch.path("ruleStatus").asText());
        assertFalse(noMatch.path("ruleMatched").asBoolean());
        JsonNode unknown=run("Detection Rule Evaluation",config,event("process_connect","{\"process_connect\":{}}"));
        assertEquals("INSUFFICIENT_EVIDENCE",unknown.path("ruleStatus").asText());
        assertFalse(unknown.has("ruleMatched"));
        verifyNoInteractions(baselines);
    }

    @Test
    void malformedWrongTypeAndRepositoryFailureDoNotSucceed() throws Exception {
        assertThrows(WorkflowNodeProcessor.NodeFailure.class,()->run("Network Connection Analysis","{}",
            event("process_connect","{\"process_connect\":")));
        assertThrows(WorkflowNodeProcessor.NodeFailure.class,()->run("Network Connection Analysis","{}",
            event("process_exec","{\"process_exec\":{}}")));
        when(baselines.findByAccount("1000")).thenThrow(new IllegalStateException("database unavailable"));
        assertThrows(IllegalStateException.class,()->run("Privilege Analysis","{}",
            event("process_exec","{\"process_exec\":{\"process\":{\"process_credentials\":{\"uid\":1000}}}}")));
    }

    @Test
    void lifecycleCorrelatesMatchingExitAndStartWithoutTreatingAbsenceAsClean() throws Exception {
        String config="{\"correlationWindowSeconds\":\"60\"}";
        TelemetryEvent exit=event("process_exit","{\"node_name\":\"host-a\",\"process_exit\":{\"time\":\"2025-01-01T00:00:05Z\",\"status\":1,\"process\":{\"exec_id\":\"x\"}}}");
        TelemetryEvent start=event("process_exec","{\"node_name\":\"host-a\",\"process_exec\":{\"process\":{\"exec_id\":\"x\",\"start_time\":\"2025-01-01T00:00:00Z\"}}}");
        when(telemetry.findBySourceAndEventTypeAndObservedAtBetweenOrderByObservedAtDesc(anyString(),anyString(),any(),any(),any()))
            .thenReturn(List.of(start),List.of(),List.of(start,start));
        JsonNode matched=run("Process Lifecycle Analysis",config,exit);
        assertEquals("MATCHED",matched.path("correlationStatus").asText());
        assertEquals(5000,matched.path("durationMillis").asLong());
        assertEquals(1,matched.path("exitStatus").asInt());
        assertEquals("TETRAGON_API_LABEL",matched.path("provenance").asText());
        JsonNode missing=run("Process Lifecycle Analysis",config,exit);
        assertEquals("START_UNAVAILABLE",missing.path("correlationStatus").asText());
        assertEquals("INSUFFICIENT_EVIDENCE",missing.path("analysisStatus").asText());
        assertEquals("AMBIGUOUS",run("Process Lifecycle Analysis",config,exit).path("correlationStatus").asText());
    }

    @Test
    void lifecycleRejectsBadInputsAndReportsIncompleteEvidence() throws Exception {
        String config="{\"correlationWindowSeconds\":\"60\"}";
        TelemetryEvent exit=event("process_exit","{\"node_name\":\"h\",\"process_exit\":{\"time\":\"2025-01-01T00:00:00Z\",\"process\":{\"exec_id\":\"x\"}}}");
        TelemetryEvent later=event("process_exec","{\"node_name\":\"h\",\"process_exec\":{\"process\":{\"exec_id\":\"x\",\"start_time\":\"2025-01-01T00:00:05Z\"}}}");
        TelemetryEvent broken=event("process_exec","{\"process_exec\":");
        when(telemetry.findBySourceAndEventTypeAndObservedAtBetweenOrderByObservedAtDesc(anyString(),anyString(),any(),any(),any()))
            .thenReturn(List.of(later),List.of(broken));
        assertEquals("INCONSISTENT_TIMESTAMPS",run("Process Lifecycle Analysis",config,exit).path("correlationStatus").asText());
        assertEquals("INCOMPLETE_CANDIDATES",run("Process Lifecycle Analysis",config,exit).path("correlationStatus").asText());
        assertEquals("IDENTITY_UNAVAILABLE",run("Process Lifecycle Analysis",config,
            event("process_exit","{\"process_exit\":{\"process\":{}}}")).path("correlationStatus").asText());
        assertThrows(WorkflowNodeProcessor.NodeFailure.class,()->run("Process Lifecycle Analysis","{\"correlationWindowSeconds\":\"86401\"}",exit));
        assertThrows(WorkflowNodeProcessor.NodeFailure.class,()->run("Process Lifecycle Analysis",config,event("process_exec","{}")));
    }

    @Test
    void lifecycleDistinguishesUnknownTimeAndLimitsCandidateSearch() throws Exception {
        String config="{\"correlationWindowSeconds\":\"60\"}";
        TelemetryEvent exit=event("process_exit","{\"node_name\":\"h\",\"process_exit\":{\"process\":{\"exec_id\":\"x\"}}}");
        TelemetryEvent start=event("process_exec","{\"node_name\":\"h\",\"process_exec\":{\"process\":{\"exec_id\":\"x\"}}}");
        when(telemetry.findBySourceAndEventTypeAndObservedAtBetweenOrderByObservedAtDesc(anyString(),anyString(),any(),any(),any()))
            .thenReturn(List.of(start),java.util.Collections.nCopies(501,start))
            .thenThrow(new IllegalStateException("database unavailable"));
        JsonNode result=run("Process Lifecycle Analysis",config,exit);
        assertEquals("MATCHED_IDENTITY_TIME_UNKNOWN",result.path("correlationStatus").asText());
        assertFalse(result.has("durationMillis"));
        assertEquals("CANDIDATE_LIMIT_EXCEEDED",run("Process Lifecycle Analysis",config,exit).path("correlationStatus").asText());
        assertThrows(IllegalStateException.class,()->run("Process Lifecycle Analysis",config,exit));
    }
}
