package com.sectenical.runtime;

import com.sectenical.common.BaseEntity;
import com.sectenical.common.EventOrigin;
import com.sectenical.workflow.Workflow;
import jakarta.persistence.*;
import java.time.Instant;

@Entity @Table(name="runtime_events")
public class RuntimeEvent extends BaseEntity {
    private String execId;
    private Long pid;
    private Long parentPid;
    private String executable;
    private String arguments;
    private String username;
    private String hostName;
    @Column(nullable=false) private Instant observedAt = Instant.now();
    @Enumerated(EnumType.STRING) @Column(nullable=false,length=32) private EventOrigin origin=EventOrigin.UNKNOWN;
    @ManyToOne @JoinColumn(name="workflow_id") private Workflow workflow;
    protected RuntimeEvent(){}
    public RuntimeEvent(String execId,Long pid,Long parentPid,String executable,String arguments,String username,String hostName){
        this.execId=execId;this.pid=pid;this.parentPid=parentPid;this.executable=executable;this.arguments=arguments;this.username=username;this.hostName=hostName;
    }
    public String getExecId(){return execId;} public Long getPid(){return pid;} public Long getParentPid(){return parentPid;}
    public String getExecutable(){return executable;} public String getArguments(){return arguments;} public String getUsername(){return username;}
    public String getHostName(){return hostName;}
    public Instant getObservedAt(){return observedAt;} public void associateWorkflow(Workflow workflow){this.workflow=workflow;}
    public EventOrigin getOrigin(){return origin;} public void setOrigin(EventOrigin origin){this.origin=java.util.Objects.requireNonNull(origin);}
    public Workflow getWorkflow(){return workflow;}
}
