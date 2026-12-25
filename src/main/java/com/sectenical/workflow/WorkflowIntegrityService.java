package com.sectenical.workflow;

import com.sectenical.audit.AuditLog;
import com.sectenical.audit.AuditLogRepository;
import com.sectenical.detection.DetectionEngine;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

@Service
public class WorkflowIntegrityService {
    private final WorkflowRepository workflows;
    private final AuditLogRepository audit;
    private final DetectionEngine detection;
    private final WorkflowDefinitionValidator validator;
    private final WorkflowDefinitionCipher cipher;
    public WorkflowIntegrityService(WorkflowRepository workflows,AuditLogRepository audit,DetectionEngine detection,WorkflowDefinitionValidator validator,WorkflowDefinitionCipher cipher){
        this.workflows=workflows;this.audit=audit;this.detection=detection;this.validator=validator;this.cipher=cipher;
    }
    public String sha256(String definition){
        try{
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(definition.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex=new StringBuilder();
            for(byte b:digest) hex.append(String.format("%02x",b));
            return hex.toString();
        }catch(Exception ex){throw new IllegalStateException("SHA-256 unavailable",ex);}
    }
    public Workflow findById(Long id){return workflows.findById(id).orElseThrow();}
    public Workflow findByName(String name){return workflows.findByName(name).orElseThrow();}
    public String designerDefinition(Workflow workflow){return cipher.decrypt(workflow.getDefinitionJson());}
    public boolean designerEncryptionConfigured(){return cipher.isConfigured();}
    @Transactional
    public Workflow registerDesigner(String name,String owner,String description,String definitionJson,String actor){
        validateDraft(definitionJson);
        Workflow workflow=register(name,owner,definitionJson);
        workflow.setDescription(description);
        workflow.setDefinitionJson(cipher.encrypt(definitionJson),actor);
        String hash=sha256(definitionJson);
        workflow.updateDefinition(hash);
        workflows.save(workflow);
        audit.save(new AuditLog(actor,"WORKFLOW_DESIGNER_SAVED",workflow.getName()+" version "+workflow.getVersion()));
        return workflow;
    }
    @Transactional
    public Workflow register(String name,String owner,String definition){
        if(workflows.findByName(name).isPresent()) throw new IllegalArgumentException("Workflow already exists");
        Workflow workflow=new Workflow(name,owner,sha256(definition));
        workflow.setApproved(false);
        return workflows.save(workflow);
    }
    @Transactional
    public Workflow updateDefinition(Long id,String definition,String actor){
        Workflow workflow=workflows.findById(id).orElseThrow();
        String hash=sha256(definition);
        workflow.updateDefinition(hash);
        workflows.save(workflow);
        audit.save(new AuditLog(actor,"WORKFLOW_MODIFIED",workflow.getName()+" hash "+hash));
        detection.detectWorkflowTampering(workflow.getName(),"Current hash differs from approved baseline");
        return workflow;
    }
    @Transactional
    public Workflow approve(Long id,String actor){
        Workflow workflow=workflows.findById(id).orElseThrow();
        String definition=designerDefinition(workflow);
        var issues=validator.validate(definition,true);
        if(!issues.isEmpty()) throw new IllegalArgumentException("Open the designer and validate a saved visual definition before approval.");
        if(!sha256(definition).equals(workflow.getCurrentSha256())) throw new IllegalArgumentException("The saved definition does not match the current workflow baseline.");
        workflow.approve(workflow.getCurrentSha256());
        workflows.save(workflow);
        audit.save(new AuditLog(actor,"WORKFLOW_BASELINE_APPROVED",workflow.getName()+" hash "+workflow.getApprovedSha256()));
        return workflow;
    }
    @Transactional
    public Workflow saveDesignerDefinition(Long id,String name,String description,String owner,String definitionJson,String actor){
        validateDraft(definitionJson);
        Workflow workflow=workflows.findById(id).orElseThrow();
        workflow.setName(name);
        workflow.setOwner(owner);
        workflow.setDescription(description);
        workflow.setDefinitionJson(cipher.encrypt(definitionJson),actor);
        String hash=sha256(definitionJson);
        workflow.updateDefinition(hash);
        workflows.save(workflow);
        audit.save(new AuditLog(actor,"WORKFLOW_DESIGNER_SAVED",workflow.getName()+" version "+workflow.getVersion()));
        return workflow;
    }
    private void validateDraft(String definitionJson){
        var issues=validator.validate(definitionJson,false);
        if(!issues.isEmpty()) throw new IllegalArgumentException(issues.get(0).message());
    }
}
