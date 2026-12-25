package com.sectenical.dashboard;

import com.sectenical.authentication.AuthenticationEvent;
import com.sectenical.authentication.AuthenticationEventRepository;
import com.sectenical.common.EventOrigin;
import com.sectenical.incident.SecurityIncident;
import com.sectenical.incident.SecurityIncidentRepository;
import com.sectenical.network.NetworkEvent;
import com.sectenical.network.NetworkEventRepository;
import com.sectenical.response.ResponseAction;
import com.sectenical.response.ResponseActionRepository;
import com.sectenical.runtime.RuntimeEvent;
import com.sectenical.runtime.RuntimeEventRepository;
import com.sectenical.telemetry.TelemetryEvent;
import com.sectenical.telemetry.TelemetryEventRepository;
import com.sectenical.workflow.Workflow;
import com.sectenical.workflow.WorkflowExecution;
import com.sectenical.workflow.WorkflowExecutionRepository;
import com.sectenical.workflow.WorkflowRepository;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.TimeZone;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties="sectenical.dashboard.time-zone=UTC")
@AutoConfigureMockMvc
@Transactional
class DashboardServiceTest {
    private static final Instant FROM=Instant.parse("2024-01-02T00:00:00Z");
    private static final Instant UNTIL=Instant.parse("2024-01-03T00:00:00Z");
    @Autowired DashboardService dashboard;
    @Autowired SecurityIncidentRepository incidents;
    @Autowired WorkflowRepository workflows;
    @Autowired WorkflowExecutionRepository executions;
    @Autowired RuntimeEventRepository runtime;
    @Autowired NetworkEventRepository network;
    @Autowired AuthenticationEventRepository authentication;
    @Autowired TelemetryEventRepository telemetry;
    @Autowired ResponseActionRepository responses;
    @Autowired EntityManager entityManager;
    @Autowired MockMvc mvc;

    private static <T> T at(T entity,String field,Instant time){
        ReflectionTestUtils.setField(entity,field,time);
        return entity;
    }

    @Test
    void aggregatesRecordedDataWithinUtcRangeAndPreservesOrigins() throws Exception {
        SecurityIncident critical=at(new SecurityIncident("Critical within range","description","CRITICAL",90),"createdAt",FROM);
        critical.setCorrelationKey("privilege:account:process");
        incidents.save(critical);
        SecurityIncident high=at(new SecurityIncident("High within range","description","HIGH",80),"createdAt",FROM.plusSeconds(60));
        high.setCorrelationKey("auth:account:source");high.acknowledge("analyst");incidents.save(high);
        SecurityIncident closed=at(new SecurityIncident("Closed within range","description","CRITICAL",90),"createdAt",FROM.plusSeconds(120));
        closed.resolve();incidents.save(closed);
        incidents.save(at(new SecurityIncident("Outside range","description","LOW",10),"createdAt",UNTIL));

        Workflow workflow=workflows.save(new Workflow("Dashboard Test Workflow","owner","a".repeat(64)));
        WorkflowExecution running=at(new WorkflowExecution(workflow,"RUNNING","scheduler"),"startedAt",FROM);
        running.setOrigin(EventOrigin.SIMULATED);executions.save(running);
        WorkflowExecution failed=at(new WorkflowExecution(workflow,"FAILED","operator"),"startedAt",FROM.plusSeconds(30));
        executions.save(failed);
        executions.save(at(new WorkflowExecution(workflow,"FAILED","later"),"startedAt",UNTIL));

        RuntimeEvent real=at(new RuntimeEvent("test-api",1L,0L,"/bin/example","","user","node-a"),"observedAt",FROM);
        real.setOrigin(EventOrigin.TETRAGON_API);runtime.save(real);
        RuntimeEvent demo=at(new RuntimeEvent("test-demo",2L,0L,"/bin/demo","","user","node-a"),"observedAt",FROM.plusSeconds(30));
        demo.setOrigin(EventOrigin.SIMULATED);runtime.save(demo);
        runtime.save(at(new RuntimeEvent("test-outside",3L,0L,"/bin/example","","user","node-b"),"observedAt",UNTIL));
        NetworkEvent connection=at(new NetworkEvent("192.0.2.1",443,"tcp","OUTBOUND"),"observedAt",FROM);
        connection.setOrigin(EventOrigin.TETRAGON_API);network.save(connection);
        AuthenticationEvent failedAuth=at(new AuthenticationEvent("svc","host","FAILED",true),"observedAt",FROM);
        failedAuth.setOrigin(EventOrigin.SIMULATED);authentication.save(failedAuth);
        authentication.save(at(new AuthenticationEvent("svc","host","SUCCESS",true),"observedAt",FROM.plusSeconds(1)));
        telemetry.save(at(new TelemetryEvent("TETRAGON:node-a","dashboard-1","process_exec","{}","event"),"observedAt",FROM));
        telemetry.save(at(new TelemetryEvent("TETRAGON:node-a","dashboard-2","malformed_json","{}","error"),"observedAt",FROM.plusSeconds(5)));
        telemetry.save(at(new TelemetryEvent("other","dashboard-3","unknown","{}","event"),"observedAt",FROM.plusSeconds(10)));
        responses.save(at(new ResponseAction(critical,"SIMULATED_ACTION","host","requester"),"createdAt",FROM));
        entityManager.flush();entityManager.clear();

        DashboardService.Snapshot result=dashboard.load(FROM,UNTIL,true);
        assertEquals(3,result.incidentCount());
        assertEquals(2,result.activeIncidents());
        assertEquals(1,result.criticalActive());
        assertEquals(1,result.highActive());
        assertEquals(2,result.severityCritical());
        assertEquals(1,result.runningExecutions());
        assertEquals(1,result.failedExecutions());
        assertEquals(1,result.runningSources().simulated());
        assertEquals(1,result.failedSources().unknown());
        assertEquals(1,result.monitoredHosts());
        assertEquals(1,result.runtimeSources().tetragonApi());
        assertEquals(1,result.runtimeSources().simulated());
        assertEquals(1,result.networkSources().tetragonApi());
        assertEquals(1,result.failedAuthentications());
        assertEquals(1,result.privilegeIncidents());
        assertEquals(1,result.authenticationIncidents());
        assertEquals(1,result.pendingResponses());
        assertEquals(3,result.telemetryCount());
        assertEquals(1,result.processExecRecords());
        assertEquals(1,result.malformedRecords());
        assertEquals(1,result.otherRecords());
        assertEquals(2,result.tetragonRecords());
        assertEquals(FROM.plusSeconds(5),result.lastTetragonRecord());
        assertEquals("Closed within range",result.incidents().get(0).getTitle());
        assertEquals(2,result.hosts().size());

        mvc.perform(get("/").with(user("admin").roles("ADMIN")).param("start","2024-01-02").param("end","2024-01-02"))
            .andExpect(status().isOk()).andExpect(content().string(containsString("value=\"2024-01-02\"")))
            .andExpect(content().string(containsString("Critical within range")))
            .andExpect(content().string(not(containsString("Outside range"))))
            .andExpect(content().string(containsString("Simulated")))
            .andExpect(content().string(containsString("response requests pending in range")));
        mvc.perform(get("/").with(user("analyst").roles("SECURITY_ANALYST")).param("start","2024-01-02").param("end","2024-01-02"))
            .andExpect(status().isOk()).andExpect(content().string(not(containsString("response requests pending in range"))));
        assertNull(dashboard.load(FROM,UNTIL,false).pendingResponses());
    }

    @Test
    void rejectsInvalidDateRanges() throws Exception {
        mvc.perform(get("/").with(user("analyst").roles("SECURITY_ANALYST")).param("start","2024-02-02").param("end","2024-02-01"))
            .andExpect(status().isBadRequest());
        mvc.perform(get("/").with(user("analyst").roles("SECURITY_ANALYST")).param("start","not-a-date"))
            .andExpect(status().isBadRequest());
    }

    @Test
    void rendersUtcTimestampsAcrossLocalMidnightWithoutChangingUtcFilters() throws Exception {
        TimeZone previous=TimeZone.getDefault();
        TimeZone.setDefault(TimeZone.getTimeZone("Asia/Dubai"));
        try {
            Workflow workflow=workflows.save(new Workflow("UTC boundary workflow","owner","b".repeat(64)));
            executions.save(at(new WorkflowExecution(workflow,"RUNNING","before-midnight"),"startedAt",UNTIL.minusSeconds(30)));
            executions.save(at(new WorkflowExecution(workflow,"RUNNING","after-midnight"),"startedAt",UNTIL));
            runtime.save(at(new RuntimeEvent("utc-boundary",1L,0L,"/bin/example","","user","utc-host"),"observedAt",UNTIL.minusSeconds(240)));
            authentication.save(at(new AuthenticationEvent("utc-account","host","SUCCESS",false),"observedAt",UNTIL.minusSeconds(180)));
            network.save(at(new NetworkEvent("192.0.2.2",443,"tcp","OUTBOUND"),"observedAt",UNTIL.minusSeconds(120)));
            telemetry.save(at(new TelemetryEvent("TETRAGON:utc-host","utc-boundary","process_exec","{}","event"),"observedAt",UNTIL.minusSeconds(3)));
            entityManager.flush();entityManager.clear();

            mvc.perform(get("/").with(user("admin").roles("ADMIN")).param("start","2024-01-02").param("end","2024-01-02"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("Display timezone: UTC")))
                .andExpect(content().string(containsString("2024-01-02 23:59:57")))
                .andExpect(content().string(containsString("2024-01-02 23:59")))
                .andExpect(content().string(containsString("2024-01-02 23:58")))
                .andExpect(content().string(containsString("2024-01-02 23:57")))
                .andExpect(content().string(containsString("2024-01-02 23:56")))
                .andExpect(content().string(not(containsString("after-midnight"))))
                .andExpect(content().string(not(containsString("2024-01-03 03:59"))));
        } finally {
            TimeZone.setDefault(previous);
        }
    }

    @Test
    void recentRowsAreLimitedAndEmptyRangesStayEmpty() {
        for(int i=0;i<10;i++)
            incidents.save(at(new SecurityIncident("Ordered "+i,"description","LOW",10),"createdAt",FROM.plusSeconds(i)));
        entityManager.flush();entityManager.clear();
        DashboardService.Snapshot result=dashboard.load(FROM,UNTIL,false);
        assertEquals(10,result.incidentCount());
        assertEquals(8,result.incidents().size());
        assertEquals("Ordered 9",result.incidents().get(0).getTitle());
        assertEquals("Ordered 2",result.incidents().get(7).getTitle());
        DashboardService.Snapshot empty=dashboard.load(Instant.parse("2099-01-01T00:00:00Z"),Instant.parse("2100-01-01T00:00:00Z"),false);
        assertEquals(0,empty.incidentCount());
        assertEquals(0,empty.telemetryCount());
        assertEquals(0,empty.runtimeSources().total());
        assertTrue(empty.incidents().isEmpty());
        assertNull(empty.lastTetragonRecord());
    }
}
