package com.sectenical.workflow;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
public interface WorkflowExecutionRepository extends JpaRepository<WorkflowExecution,Long>{
    boolean existsByWorkflowIdAndTriggerEventId(Long workflowId,Long triggerEventId);
    Optional<WorkflowExecution> findByWorkflowIdAndTriggerEventId(Long workflowId,Long triggerEventId);
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select e from WorkflowExecution e where e.id=:id")
    Optional<WorkflowExecution> findForUpdate(@Param("id") Long id);
    @Query("select e.id from WorkflowExecution e where e.status='RUNNING' and e.deadlineAt <= :now")
    List<Long> findExpiredIds(@Param("now") Instant now,org.springframework.data.domain.Pageable pageable);
}
