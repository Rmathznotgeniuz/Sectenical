package com.sectenical.dashboard;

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

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties="sectenical.dashboard.time-zone=Asia/Dubai")
@AutoConfigureMockMvc
@Transactional
class DashboardDubaiTimeZoneTest {
    @Autowired WorkflowRepository workflows;
    @Autowired WorkflowExecutionRepository executions;
    @Autowired EntityManager entityManager;
    @Autowired MockMvc mvc;

    @Test
    void displaysDubaiTimeWhileKeepingUtcCalendarDateFilters() throws Exception {
        Workflow workflow=workflows.save(new Workflow("Dubai boundary workflow","owner","c".repeat(64)));
        WorkflowExecution before=new WorkflowExecution(workflow,"RUNNING","before-midnight");
        ReflectionTestUtils.setField(before,"startedAt",Instant.parse("2024-01-02T23:59:00Z"));
        executions.save(before);
        WorkflowExecution after=new WorkflowExecution(workflow,"RUNNING","after-midnight");
        ReflectionTestUtils.setField(after,"startedAt",Instant.parse("2024-01-03T00:00:00Z"));
        executions.save(after);
        entityManager.flush();entityManager.clear();

        mvc.perform(get("/").with(user("admin").roles("ADMIN")).param("start","2024-01-02").param("end","2024-01-02"))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("UTC date filters")))
            .andExpect(content().string(containsString("Display timezone: Asia/Dubai")))
            .andExpect(content().string(containsString("2024-01-03 03:59")))
            .andExpect(content().string(containsString("before-midnight")))
            .andExpect(content().string(not(containsString("after-midnight"))));
    }
}
