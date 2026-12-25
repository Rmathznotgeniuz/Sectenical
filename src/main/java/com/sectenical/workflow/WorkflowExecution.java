package com.sectenical.workflow;

import com.sectenical.common.BaseEntity;
import com.sectenical.common.EventOrigin;
import jakarta.persistence.*;
import java.time.Instant;

@Entity @Table(name="workflow_executions")
public class WorkflowExecution extends BaseEntity {
    @ManyToOne(optional=false) @JoinColumn(name="workflow_id")
    private Workflow workflow;
    @Column(nullable=false) private String status;
    @Column(nullable=false) private Instant startedAt = Instant.now();
    private String initiatedBy;
    private String result;
    private Long triggerEventId;
    @Column(length=64) private String definitionHash;
    private Instant completedAt;
    @Column(length=80) private String nextNodeId;
    @Column(columnDefinition="text") private String contextJson;
    private Instant deadlineAt;
    @Column(length=64) private String eventFingerprint;
    @Column(nullable=false) private boolean partial;
    @Enumerated(EnumType.STRING) @Column(nullable=false,length=32) private EventOrigin origin=EventOrigin.UNKNOWN;
    protected WorkflowExecution(){}
    public WorkflowExecution(Workflow workflow,String status,String initiatedBy){this.workflow=workflow;this.status=status;this.initiatedBy=initiatedBy;}
    public Workflow getWorkflow(){return workflow;} public String getStatus(){return status;}
    public Instant getStartedAt(){return startedAt;} public String getInitiatedBy(){return initiatedBy;}
    public EventOrigin getOrigin(){return origin;} public void setOrigin(EventOrigin origin){this.origin=java.util.Objects.requireNonNull(origin);}
    public Long getTriggerEventId(){return triggerEventId;}
    public String getDefinitionHash(){return definitionHash;}
    public Instant getCompletedAt(){return completedAt;}
    public String getNextNodeId(){return nextNodeId;}
    public String getContextJson(){return contextJson;}
    public Instant getDeadlineAt(){return deadlineAt;}
    public String getEventFingerprint(){return eventFingerprint;}
    public boolean isPartial(){return partial;}
    public void setTriggerEventId(Long triggerEventId){this.triggerEventId=triggerEventId;}
    public void setDefinitionHash(String definitionHash){this.definitionHash=definitionHash;}
    public void initialize(String nextNodeId,String contextJson,Instant deadlineAt,String eventFingerprint){
        this.nextNodeId=nextNodeId;this.contextJson=contextJson;this.deadlineAt=deadlineAt;this.eventFingerprint=eventFingerprint;
    }
    public void advance(String nextNodeId,String contextJson,boolean partial){
        this.nextNodeId=nextNodeId;this.contextJson=contextJson;this.partial=partial;
    }
    public void finish(String status,String result){this.status=status;this.result=result;this.completedAt=Instant.now();this.nextNodeId=null;}
}
