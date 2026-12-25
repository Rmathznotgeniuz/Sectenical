package com.sectenical.dashboard;

import com.sectenical.audit.*;
import com.sectenical.authentication.*;
import com.sectenical.detection.*;
import com.sectenical.incident.*;
import com.sectenical.network.*;
import com.sectenical.response.*;
import com.sectenical.runtime.*;
import com.sectenical.workflow.*;
import org.springframework.data.domain.Sort;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;

@Controller
public class DashboardController {
    private final SecurityIncidentRepository incidents; private final IncidentEventRepository incidentEvents;
    private final RuntimeEventRepository runtime; private final NetworkEventRepository network;
    private final WorkflowRepository workflows; private final WorkflowExecutionRepository executions;
    private final AuthenticationEventRepository auth; private final DetectionRuleRepository rules;
    private final ResponseActionRepository responses; private final AuditLogRepository audit;
    private final DashboardService dashboard;
    private final ZoneId dashboardTimeZone;

    public DashboardController(SecurityIncidentRepository incidents,IncidentEventRepository incidentEvents,
        RuntimeEventRepository runtime,NetworkEventRepository network,WorkflowRepository workflows,
        WorkflowExecutionRepository executions,AuthenticationEventRepository auth,DetectionRuleRepository rules,
        ResponseActionRepository responses,AuditLogRepository audit,DashboardService dashboard,
        @Value("${sectenical.dashboard.time-zone:UTC}") String dashboardTimeZone){
        this.incidents=incidents;this.incidentEvents=incidentEvents;this.runtime=runtime;this.network=network;
        this.workflows=workflows;this.executions=executions;this.auth=auth;this.rules=rules;
        this.responses=responses;this.audit=audit;this.dashboard=dashboard;
        this.dashboardTimeZone=ZoneId.of(dashboardTimeZone);
    }

    @GetMapping("/") public String overview(Model model,Authentication authentication,
        @RequestParam(name="start",required=false) @DateTimeFormat(iso=DateTimeFormat.ISO.DATE) LocalDate start,
        @RequestParam(name="end",required=false) @DateTimeFormat(iso=DateTimeFormat.ISO.DATE) LocalDate end){
        if((start!=null&&(start.getYear()<1||start.getYear()>9999))||(end!=null&&(end.getYear()<1||end.getYear()>9999)))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Dates must be between years 0001 and 9999");
        if(start!=null&&end!=null&&start.isAfter(end)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Start date must not be after end date");
        Instant from=start==null?Instant.parse("0001-01-01T00:00:00Z"):start.atStartOfDay(ZoneOffset.UTC).toInstant();
        Instant until=end==null?LocalDate.of(10000,1,1).atStartOfDay(ZoneOffset.UTC).toInstant():end.plusDays(1).atStartOfDay(ZoneOffset.UTC).toInstant();
        boolean admin=authentication!=null&&authentication.getAuthorities().stream().anyMatch(a->"ROLE_ADMIN".equals(a.getAuthority()));
        model.addAttribute("page","overview");
        model.addAttribute("dashboard",dashboard.load(from,until,admin));
        model.addAttribute("dashboardTimeZone",dashboardTimeZone);
        model.addAttribute("start",start);
        model.addAttribute("end",end);
        return "overview";
    }
    @GetMapping("/login") public String login(){return "login";}
    @GetMapping("/profile") public String profile(Model model){model.addAttribute("page","profile");model.addAttribute("title","Profile");return "profile";}
    @GetMapping("/config") @PreAuthorize("hasRole('ADMIN')") public String config(Model model){model.addAttribute("page","config");model.addAttribute("title","System Configuration");return "config";}
    @GetMapping("/incidents") public String incidents(Model model){model.addAttribute("page","incidents");model.addAttribute("incidents",incidents.findAll());return "incidents";}
    @GetMapping("/incidents/{id}") public String incident(@PathVariable Long id,Model model){
        SecurityIncident incident=incidents.findById(id).orElseThrow();
        model.addAttribute("page","incidents");model.addAttribute("incident",incident);model.addAttribute("timeline",incidentEvents.findByIncidentIdOrderByCreatedAtDesc(id));
        return "incident-detail";
    }
    @PostMapping("/incidents/{id}/acknowledge") public String acknowledge(@PathVariable Long id,Authentication authn){
        SecurityIncident incident=incidents.findById(id).orElseThrow();incident.acknowledge(authn.getName());incidents.save(incident);
        incidentEvents.save(new IncidentEvent(incident,"ACKNOWLEDGED","Incident acknowledged",""+authn.getName()));
        audit.save(new AuditLog(authn.getName(),"INCIDENT_ACKNOWLEDGED","Incident "+id));return "redirect:/incidents/"+id;
    }
    @PostMapping("/incidents/{id}/resolve") public String resolve(@PathVariable Long id,Authentication authn){
        SecurityIncident incident=incidents.findById(id).orElseThrow();incident.resolve();incidents.save(incident);
        audit.save(new AuditLog(authn.getName(),"INCIDENT_CLOSED","Incident "+id));return "redirect:/incidents/"+id;
    }
    @PostMapping("/incidents/{id}/notes") public String notes(@PathVariable Long id,@RequestParam String notes,Authentication authn){
        SecurityIncident incident=incidents.findById(id).orElseThrow();incident.setInvestigationNotes(notes);incidents.save(incident);
        audit.save(new AuditLog(authn.getName(),"NOTES_UPDATED","Incident "+id));return "redirect:/incidents/"+id;
    }
    @GetMapping("/runtime") public String runtime(Model model){model.addAttribute("page","runtime");model.addAttribute("events",runtime.findAll());return "runtime";}
    @GetMapping("/network") public String network(Model model){model.addAttribute("page","network");model.addAttribute("events",network.findAll());return "network";}
    @GetMapping("/workflows") public String workflows(Model model){model.addAttribute("page","workflows");model.addAttribute("workflows",workflows.findAll());return "workflows";}
    @GetMapping("/workflows/executions") public String workflowExecutions(Model model){model.addAttribute("page","executions");model.addAttribute("executions",executions.findAll(Sort.by(Sort.Direction.DESC,"startedAt")));return "workflow-executions";}
    @GetMapping("/privilege") public String privilege(Model model){model.addAttribute("page","privilege");model.addAttribute("authEvents",auth.findAll());model.addAttribute("runtimeEvents",runtime.findAll());return "privilege";}
    @GetMapping("/authentication") public String authentication(Model model){model.addAttribute("page","authentication");model.addAttribute("authEvents",auth.findAll());return "authentication";}
    @GetMapping("/rules") public String rules(Model model){model.addAttribute("page","rules");model.addAttribute("rules",rules.findAll());return "rules";}
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/rules/{id}/toggle") public String toggleRule(@PathVariable Long id,Authentication authn){
        DetectionRule rule=rules.findById(id).orElseThrow();rule.setEnabled(!rule.isEnabled());rules.save(rule);
        audit.save(new AuditLog(authn.getName(),"RULE_TOGGLED",rule.getName()+": "+rule.isEnabled()));
        return "redirect:/rules";
    }
    @GetMapping("/audit") public String audit(Model model){model.addAttribute("page","audit");model.addAttribute("logs",audit.findTop100ByOrderByCreatedAtDesc());return "audit";}
    @GetMapping("/approvals") public String approvals(Model model){model.addAttribute("page","approvals");model.addAttribute("responses",responses.findAll());return "approvals";}
    @PostMapping("/approvals/{id}/approve") public String approve(@PathVariable Long id,@RequestParam String result,Authentication authn){
        ResponseAction action=responses.findById(id).orElseThrow();
        action.approve(authn.getName(),result);
        responses.save(action);
        audit.save(new AuditLog(authn.getName(),"RESPONSE_APPROVED",action.getActionType()+" "+action.getTarget()));
        return "redirect:/approvals";
    }
    @PostMapping("/approvals/{id}/reject") public String reject(@PathVariable Long id,@RequestParam String result,Authentication authn){
        ResponseAction action=responses.findById(id).orElseThrow();
        action.reject(authn.getName(),result);
        responses.save(action);
        audit.save(new AuditLog(authn.getName(),"RESPONSE_REJECTED",action.getActionType()+" "+action.getTarget()));
        return "redirect:/approvals";
    }
    @PostMapping("/incidents/{id}/response") public String response(@PathVariable Long id,@RequestParam String actionType,Authentication authn){
        SecurityIncident incident=incidents.findById(id).orElseThrow();
        responses.save(new ResponseAction(incident,actionType,"Affected asset",""+authn.getName()));
        audit.save(new AuditLog(authn.getName(),"RESPONSE_REQUESTED",actionType+" for incident "+id));
        return "redirect:/incidents/"+id;
    }
}
