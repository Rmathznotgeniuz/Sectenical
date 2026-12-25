package com.sectenical.workflow;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface WorkflowNodeExecutionRepository extends JpaRepository<WorkflowNodeExecution,Long> {
    List<WorkflowNodeExecution> findByWorkflowExecutionIdOrderById(Long workflowExecutionId);
    java.util.Optional<WorkflowNodeExecution> findFirstByWorkflowExecutionIdAndStatus(Long workflowExecutionId,String status);
}
