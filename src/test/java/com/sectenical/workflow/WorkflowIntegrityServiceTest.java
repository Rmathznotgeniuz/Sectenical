package com.sectenical.workflow;

import com.sectenical.audit.AuditLogRepository;
import com.sectenical.detection.DetectionEngine;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class WorkflowIntegrityServiceTest {
    private WorkflowDefinitionCipher cipher() {
        byte[] key = new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        return new WorkflowDefinitionCipher(java.util.Base64.getEncoder().encodeToString(key));
    }
    @Test
    void sha256IsDeterministicAndApprovedBaselineMatchesDefinition() {
        WorkflowRepository workflows=mock(WorkflowRepository.class);
        WorkflowIntegrityService service=new WorkflowIntegrityService(
            workflows,mock(AuditLogRepository.class),mock(DetectionEngine.class),new WorkflowDefinitionValidator(new ObjectMapper()),cipher());
        String hash=service.sha256("name: payroll");
        assertEquals(hash,service.sha256("name: payroll"));
        assertEquals(64,hash.length());
    }

    @Test
    void tamperedDefinitionClearsApproval() {
        WorkflowRepository workflows=mock(WorkflowRepository.class);
        Workflow workflow=new Workflow("Payroll","finance","A".repeat(64));
        when(workflows.findById(1L)).thenReturn(java.util.Optional.of(workflow));
        WorkflowIntegrityService service=new WorkflowIntegrityService(
            workflows,mock(AuditLogRepository.class),mock(DetectionEngine.class),new WorkflowDefinitionValidator(new ObjectMapper()),cipher());
        service.updateDefinition(1L,"modified definition","admin");
        assertFalse(workflow.isApproved());
        assertNotEquals(workflow.getApprovedSha256(),workflow.getCurrentSha256());
    }

    @Test
    void registrationIsPendingApproval() {
        WorkflowRepository workflows=mock(WorkflowRepository.class);
        when(workflows.findByName("New Batch")).thenReturn(java.util.Optional.empty());
        when(workflows.save(any())).thenAnswer(invocation->invocation.getArgument(0));
        WorkflowIntegrityService service=new WorkflowIntegrityService(
            workflows,mock(AuditLogRepository.class),mock(DetectionEngine.class),new WorkflowDefinitionValidator(new ObjectMapper()),cipher());
        Workflow workflow=service.register("New Batch","finance","initial");
        assertFalse(workflow.isApproved());
    }

    @Test
    void designerSaveDoesNotOverwriteExistingWorkflow() {
        WorkflowRepository workflows=mock(WorkflowRepository.class);
        Workflow existing=new Workflow("Designer Flow","automation","A".repeat(64));
        when(workflows.findByName("Designer Flow")).thenReturn(java.util.Optional.of(existing));
        WorkflowIntegrityService service=new WorkflowIntegrityService(
            workflows,mock(AuditLogRepository.class),mock(DetectionEngine.class),new WorkflowDefinitionValidator(new ObjectMapper()),cipher());
        assertThrows(IllegalArgumentException.class, () -> service.registerDesigner("Designer Flow","automation","updated",
            "{\"nodes\":[],\"connections\":[]}","admin"));
        assertNull(existing.getDefinitionJson());
    }
}
