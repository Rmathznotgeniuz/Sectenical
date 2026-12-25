package com.sectenical.workflow;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

@Configuration
@EnableScheduling
public class WorkflowExecutionScheduler {
    private final WorkflowExecutionService executions;

    public WorkflowExecutionScheduler(WorkflowExecutionService executions){this.executions=executions;}

    @Scheduled(fixedDelay=30000,initialDelay=30000)
    public void expireOverdueExecutions(){executions.expireOverdueExecutions();}
}
