package com.sectenical.incident;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;
import java.time.Instant;

@Entity @Table(name="security_incidents")
public class SecurityIncident extends BaseEntity {
    @Column(nullable=false) private String title;
    @Column(nullable=false,length=2000) private String description;
    @Column(nullable=false) private String severity;
    @Column(nullable=false) private int riskScore;
    @Column(nullable=false) private String status="OPEN";
    private String acknowledgementBy;
    private Instant acknowledgedAt;
    @Column(length=4000) private String investigationNotes;
    @Column(length=512) private String correlationKey;
    protected SecurityIncident(){}
    public SecurityIncident(String title,String description,String severity,int riskScore){
        this.title=title;this.description=description;this.severity=severity;this.riskScore=riskScore;
    }
    public String getTitle(){return title;} public String getDescription(){return description;}
    public String getSeverity(){return severity;} public int getRiskScore(){return riskScore;}
    public String getStatus(){return status;} public String getAcknowledgementBy(){return acknowledgementBy;}
    public String getInvestigationNotes(){return investigationNotes;}
    public String getCorrelationKey(){return correlationKey;}
    public void setCorrelationKey(String correlationKey){this.correlationKey=correlationKey;}
    public void acknowledge(String actor){status="INVESTIGATING";acknowledgementBy=actor;acknowledgedAt=Instant.now();}
    public void setInvestigationNotes(String notes){investigationNotes=notes;}
    public void resolve(){status="CLOSED";}
}
