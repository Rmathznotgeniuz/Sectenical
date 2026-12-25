package com.sectenical.workflow;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;

@Entity @Table(name="workflows")
public class Workflow extends BaseEntity {
    @Column(unique=true, nullable=false) private String name;
    @Column(nullable=false) private String owner;
    private String approvedSha256;
    private String currentSha256;
    @Column(nullable=false) private boolean active = true;
    @Column(nullable=false) private boolean approved = false;
    @Column(length=4000) private String description;
    @Column(columnDefinition="text") private String definitionJson;
    private String version="1";
    private String modifiedBy;
    protected Workflow() {}
    public Workflow(String name,String owner,String sha256) { this.name=name; this.owner=owner; this.currentSha256=sha256; this.approvedSha256=sha256; this.approved=true; }
    public String getName(){return name;} public String getOwner(){return owner;}
    public String getApprovedSha256(){return approvedSha256;} public String getCurrentSha256(){return currentSha256;}
    public boolean isActive(){return active;} public boolean isApproved(){return approved;}
    public String getDescription(){return description;} public String getDefinitionJson(){return definitionJson;}
    public String getVersion(){return version;} public String getModifiedBy(){return modifiedBy;}
    public void setDescription(String description){this.description=description;}
    public void setName(String name){this.name=name;}
    public void setOwner(String owner){this.owner=owner;}
    public void setDefinitionJson(String definitionJson,String modifiedBy){
        this.definitionJson=definitionJson;this.modifiedBy=modifiedBy;
        try{int n=Integer.parseInt(version);version=String.valueOf(n+1);}catch(Exception ignored){version="2";}
        currentSha256=null;
    }
    public void updateDefinition(String sha){ currentSha256=sha; approved=false; }
    public void approve(String sha){ approvedSha256=sha; currentSha256=sha; approved=true; }
    public void setApproved(boolean approved){this.approved=approved;}
    public void setActive(boolean active){this.active=active;}
}
