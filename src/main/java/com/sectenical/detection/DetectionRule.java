package com.sectenical.detection;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;

@Entity @Table(name="detection_rules")
public class DetectionRule extends BaseEntity {
    @Column(unique=true,nullable=false) private String name;
    @Column(nullable=false,length=2000) private String description;
    @Column(nullable=false) private int riskScore;
    @Column(nullable=false) private boolean enabled=true;
    protected DetectionRule(){}
    public DetectionRule(String name,String description,int riskScore){this.name=name;this.description=description;this.riskScore=riskScore;}
    public String getName(){return name;} public String getDescription(){return description;}
    public int getRiskScore(){return riskScore;} public boolean isEnabled(){return enabled;}
    public void setEnabled(boolean enabled){this.enabled=enabled;}
}
