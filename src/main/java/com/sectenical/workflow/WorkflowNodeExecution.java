package com.sectenical.workflow;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name="workflow_node_executions")
public class WorkflowNodeExecution extends BaseEntity {
    @ManyToOne(optional=false) @JoinColumn(name="workflow_execution_id")
    private WorkflowExecution workflowExecution;
    @Column(nullable=false,length=80) private String nodeId;
    @Column(nullable=false) private String nodeType;
    @Column(nullable=false,length=32) private String status;
    @Column(nullable=false) private Instant startedAt;
    private Instant completedAt;
    @Column(columnDefinition="text") private String outputJson;
    @Column(length=1000) private String errorMessage;

    protected WorkflowNodeExecution(){}
    public WorkflowNodeExecution(WorkflowExecution execution,String nodeId,String nodeType,Instant startedAt){
        this.workflowExecution=execution;this.nodeId=nodeId;this.nodeType=nodeType;this.status="RUNNING";
        this.startedAt=startedAt;
    }
    public WorkflowNodeExecution(WorkflowExecution execution,String nodeId,String nodeType,String status,
                                 Instant startedAt,String outputJson,String errorMessage){
        this.workflowExecution=execution;this.nodeId=nodeId;this.nodeType=nodeType;this.status=status;
        this.startedAt=startedAt;this.completedAt=Instant.now();this.outputJson=outputJson;this.errorMessage=errorMessage;
    }
    public String getNodeId(){return nodeId;}
    public String getNodeType(){return nodeType;}
    public String getStatus(){return status;}
    public String getOutputJson(){return outputJson;}
    public String getErrorMessage(){return errorMessage;}
    public Instant getStartedAt(){return startedAt;}
    public Instant getCompletedAt(){return completedAt;}
    public void finish(String status,String outputJson,String errorMessage){
        this.status=status;this.outputJson=outputJson;this.errorMessage=errorMessage;this.completedAt=Instant.now();
    }
}
