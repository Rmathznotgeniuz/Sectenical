package com.sectenical.workflow;

import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

@Controller
@RequestMapping("/workflows")
public class WorkflowController {
    private final WorkflowIntegrityService integrity;
    private final WorkflowDefinitionValidator validator;
    private final WorkflowExecutionService executionService;
    private final WorkflowExecutionRepository executions;
    private final WorkflowNodeExecutionRepository history;
    public WorkflowController(WorkflowIntegrityService integrity,WorkflowDefinitionValidator validator,
                              WorkflowExecutionService executionService,WorkflowExecutionRepository executions,
                              WorkflowNodeExecutionRepository history){
        this.integrity=integrity;this.validator=validator;this.executionService=executionService;
        this.executions=executions;this.history=history;
    }
    @GetMapping("/schema")
    @ResponseBody
    public java.util.Map<String,java.util.List<WorkflowDefinitionValidator.Field>> schema(){return validator.schemasByType();}
    @PostMapping("/validate")
    @ResponseBody
    public java.util.List<WorkflowDefinitionValidator.Issue> validate(@RequestParam String definitionJson,@RequestParam(defaultValue="true") boolean complete){return validator.validate(definitionJson,complete);}
    @GetMapping("/designer")
    public String designer(org.springframework.ui.Model model){
        model.addAttribute("page","designer");
        model.addAttribute("workflow",null);
        model.addAttribute("encryptionConfigured",integrity.designerEncryptionConfigured());
        return "workflow-designer";
    }
    @PostMapping("/designer/save")
    @PreAuthorize("hasRole('ADMIN')")
    public String saveDesignerNew(@RequestParam String name,@RequestParam String owner,
        @RequestParam(defaultValue="") String description,@RequestParam String definitionJson,
        Authentication authentication){
        Workflow workflow;
        try { workflow=integrity.registerDesigner(name,owner,description,definitionJson,authentication.getName()); }
        catch(IllegalArgumentException ex) { throw new ResponseStatusException(HttpStatus.BAD_REQUEST,ex.getMessage(),ex); }
        catch(IllegalStateException ex) { throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,ex.getMessage(),ex); }
        return "redirect:/workflows/"+workflow.getId()+"/designer";
    }
    @PostMapping("/register")
    @PreAuthorize("hasRole('ADMIN')")
    public String register(@RequestParam String name,@RequestParam String owner,
                           @RequestParam String definition,Authentication authentication){
        integrity.register(name,owner,definition);
        return "redirect:/workflows";
    }
    @PostMapping("/{id}/update")
    @PreAuthorize("hasRole('ADMIN')")
    public String update(@PathVariable Long id,@RequestParam String definition,Authentication authentication){
        integrity.updateDefinition(id,definition,authentication.getName());
        return "redirect:/workflows";
    }
    @PostMapping("/{id}/approve")
    @PreAuthorize("hasRole('ADMIN')")
    public String approve(@PathVariable Long id,Authentication authentication,RedirectAttributes redirect){
        try { integrity.approve(id,authentication.getName()); }
        catch(IllegalArgumentException | IllegalStateException ex) { redirect.addFlashAttribute("workflowError",ex.getMessage()); }
        return "redirect:/workflows";
    }
    @GetMapping("/{id}/designer")
    public String designer(@PathVariable Long id,org.springframework.ui.Model model){
        model.addAttribute("page","designer");
        Workflow workflow=integrity.findById(id);
        model.addAttribute("workflow",workflow);
        model.addAttribute("encryptionConfigured",integrity.designerEncryptionConfigured());
        try { model.addAttribute("definitionJson",integrity.designerDefinition(workflow)); }
        catch(IllegalStateException ex) { model.addAttribute("workflowLoadError",ex.getMessage()); }
        return "workflow-designer";
    }
    @PostMapping("/{id}/definition")
    @PreAuthorize("hasRole('ADMIN')")
    public String saveDefinition(@PathVariable Long id,@RequestParam String name,
        @RequestParam(defaultValue="") String description,@RequestParam(defaultValue="") String owner,
        @RequestParam String definitionJson,Authentication authentication){
        try { integrity.saveDesignerDefinition(id,name,description,owner,definitionJson,authentication.getName()); }
        catch(IllegalArgumentException ex) { throw new ResponseStatusException(HttpStatus.BAD_REQUEST,ex.getMessage(),ex); }
        catch(IllegalStateException ex) { throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,ex.getMessage(),ex); }
        return "redirect:/workflows/"+id+"/designer";
    }

    @PostMapping("/{id}/execute-telemetry")
    @PreAuthorize("hasRole('ADMIN')")
    public String executeTelemetry(@PathVariable Long id,@RequestParam Long telemetryEventId,RedirectAttributes redirect){
        try {
            WorkflowExecution execution=executionService.runOnTelemetry(id,telemetryEventId);
            redirect.addFlashAttribute("workflowExecutionMessage",
                "Execution "+execution.getId()+" finished with status "+execution.getStatus()+".");
        } catch(IllegalArgumentException ex) {
            redirect.addFlashAttribute("workflowExecutionError",ex.getMessage());
        }
        return "redirect:/workflows/"+id+"/designer";
    }

    @GetMapping("/executions/{id}/history")
    @ResponseBody
    @PreAuthorize("hasRole('ADMIN')")
    public java.util.List<NodeHistory> history(@PathVariable Long id){
        if(!executions.existsById(id)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        return history.findByWorkflowExecutionIdOrderById(id).stream()
            .map(node->new NodeHistory(node.getNodeId(),node.getNodeType(),node.getStatus(),
                node.getOutputJson(),node.getErrorMessage(),node.getStartedAt(),node.getCompletedAt())).toList();
    }
    @PostMapping("/executions/{id}/cancel")
    @ResponseBody
    @PreAuthorize("hasRole('ADMIN')")
    public java.util.Map<String,String> cancel(@PathVariable Long id){
        try { executionService.cancel(id); }
        catch(IllegalArgumentException ex) { throw new ResponseStatusException(HttpStatus.CONFLICT,ex.getMessage(),ex); }
        return java.util.Map.of("status","CANCELLED");
    }
    public record NodeHistory(String nodeId,String type,String status,String outputJson,String errorMessage,
                              java.time.Instant startedAt,java.time.Instant completedAt){}
}
