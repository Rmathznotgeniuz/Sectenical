package com.sectenical.incident;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;

@Entity @Table(name="incident_events")
public class IncidentEvent extends BaseEntity {
    @ManyToOne(optional=false) @JoinColumn(name="incident_id") private SecurityIncident incident;
    @Column(nullable=false) private String eventType;
    @Column(nullable=false,length=2000) private String detail;
    @Column(nullable=false) private String actor="SYSTEM";
    protected IncidentEvent(){}
    public IncidentEvent(SecurityIncident incident,String eventType,String detail,String actor){
        this.incident=incident;this.eventType=eventType;this.detail=detail;this.actor=actor;
    }
    public SecurityIncident getIncident(){return incident;} public String getEventType(){return eventType;}
    public String getDetail(){return detail;} public String getActor(){return actor;}
}
