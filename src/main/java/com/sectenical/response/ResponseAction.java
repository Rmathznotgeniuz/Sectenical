package com.sectenical.response;

import com.sectenical.common.BaseEntity;
import com.sectenical.incident.SecurityIncident;
import jakarta.persistence.*;
import java.time.Instant;

@Entity @Table(name="response_actions")
public class ResponseAction extends BaseEntity {
    @ManyToOne(optional=false) @JoinColumn(name="incident_id") private SecurityIncident incident;
    @Column(nullable=false) private String actionType;
    @Column(nullable=false) private String target;
    @Column(nullable=false) private String status="REQUESTED";
    private String requestedBy;
    private String result;
    private String approver;
    private Instant decidedAt;
    @Version
    private long version;
    protected ResponseAction(){}
    public ResponseAction(SecurityIncident incident,String actionType,String target,String requestedBy){
        this.incident=incident;this.actionType=actionType;this.target=target;this.requestedBy=requestedBy;
    }
    public SecurityIncident getIncident(){return incident;} public String getActionType(){return actionType;}
    public String getTarget(){return target;} public String getStatus(){return status;}
    public String getRequestedBy(){return requestedBy;} public String getResult(){return result;}
    public String getApprover(){return approver;}
    public Instant getDecidedAt(){return decidedAt;}
    public void approve(String approver,String result){
        decide(approver,result,"APPROVED");
    }
    public void reject(String approver,String result){
        decide(approver,result,"REJECTED");
    }
    private void decide(String approver,String result,String newStatus){
        if(!"REQUESTED".equals(status)){
            throw new IllegalStateException("Response action has already reached a terminal state");
        }
        if(requestedBy!=null&&requestedBy.equalsIgnoreCase(approver)){
            throw new IllegalArgumentException("Requester cannot approve or reject their own response");
        }
        this.status=newStatus;
        this.approver=approver;
        this.decidedAt=Instant.now();
        this.result=result;
    }
}
