package com.sectenical.privilege;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;

@Entity @Table(name="privilege_baselines")
public class PrivilegeBaseline extends BaseEntity {
    @Column(unique=true,nullable=false) private String account;
    @Column(nullable=false) private String approvedRole;
    @Column(length=2000) private String allowedHosts;
    @Column(length=4000) private String allowedExecutables;
    @Column(nullable=false) private boolean active=true;
    protected PrivilegeBaseline(){}
    public PrivilegeBaseline(String account,String approvedRole,String allowedHosts,String allowedExecutables){
        this.account=account;this.approvedRole=approvedRole;this.allowedHosts=allowedHosts;this.allowedExecutables=allowedExecutables;
    }
    public String getAccount(){return account;} public String getApprovedRole(){return approvedRole;}
    public String getAllowedHosts(){return allowedHosts;} public String getAllowedExecutables(){return allowedExecutables;}
    public boolean isActive(){return active;}
}
