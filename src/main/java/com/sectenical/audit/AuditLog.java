package com.sectenical.audit;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;

@Entity @Table(name="audit_logs")
public class AuditLog extends BaseEntity {
    @Column(nullable=false) private String actor;
    @Column(nullable=false) private String action;
    @Column(nullable=false,length=2000) private String detail;
    protected AuditLog(){}
    public AuditLog(String actor,String action,String detail){this.actor=actor;this.action=action;this.detail=detail;}
    public String getActor(){return actor;} public String getAction(){return action;} public String getDetail(){return detail;}
}
