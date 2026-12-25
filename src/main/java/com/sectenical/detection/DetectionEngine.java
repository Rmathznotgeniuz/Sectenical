package com.sectenical.detection;

import com.sectenical.audit.*;
import com.sectenical.incident.*;
import com.sectenical.runtime.RuntimeEvent;
import com.sectenical.network.NetworkEvent;
import com.sectenical.network.NetworkAllowlistRepository;
import com.sectenical.privilege.PrivilegeBaselineRepository;
import com.sectenical.authentication.AuthenticationEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.beans.factory.annotation.Autowired;
import java.time.Duration;
import java.time.Instant;

@Service
public class DetectionEngine {
    private final SecurityIncidentRepository incidents;
    private final IncidentEventRepository incidentEvents;
    private final DetectionRuleRepository rules;
    private final AuditLogRepository audit;
    private PrivilegeBaselineRepository privileges;
    private NetworkAllowlistRepository allowlist;
    private AuthenticationEventRepository authenticationEvents;

    @Autowired
    public DetectionEngine(SecurityIncidentRepository incidents,IncidentEventRepository incidentEvents,
                           DetectionRuleRepository rules,AuditLogRepository audit){
        this.incidents=incidents;this.incidentEvents=incidentEvents;this.rules=rules;this.audit=audit;
    }
    public DetectionEngine(SecurityIncidentRepository incidents,IncidentEventRepository incidentEvents,
                           DetectionRuleRepository rules,AuditLogRepository audit,
                           PrivilegeBaselineRepository privileges,NetworkAllowlistRepository allowlist){
        this(incidents,incidentEvents,rules,audit);
        this.privileges=privileges;this.allowlist=allowlist;
    }
    public DetectionEngine(SecurityIncidentRepository incidents,IncidentEventRepository incidentEvents,
                           DetectionRuleRepository rules,AuditLogRepository audit,
                           PrivilegeBaselineRepository privileges,NetworkAllowlistRepository allowlist,
                           AuthenticationEventRepository authenticationEvents){
        this(incidents,incidentEvents,rules,audit,privileges,allowlist);
        this.authenticationEvents=authenticationEvents;
    }

    @Transactional
    public SecurityIncident detectRuntime(RuntimeEvent event){
        if(privileges!=null&&event.getUsername()!=null){
            var baseline=privileges.findByAccount(event.getUsername());
            if(baseline.isPresent()){
                String allowedHosts=baseline.get().getAllowedHosts();
                if(event.getHostName()!=null&&outsideList(allowedHosts,event.getHostName())){
                    return create("Privilege baseline host violation",
                        "Account " + event.getUsername() + " executed from unexpected host " + event.getHostName(),
                        "HIGH",88,"PRIVILEGE","privilege-host:"+event.getUsername()+":"+event.getHostName());
                }
                String allowed=baseline.get().getAllowedExecutables();
                if(outsideList(allowed,event.getExecutable()==null?"":event.getExecutable())){
                    return create("Privilege escalation baseline violation",
                        "Executable " + event.getExecutable() + " is not approved for account " + event.getUsername(),
                        "CRITICAL",90,"PRIVILEGE","privilege:"+event.getUsername()+":"+event.getExecutable());
                }
            }
        }
        if(assessRuntimeExecutable(event.getExecutable())==Assessment.MATCH){
            return create("Suspicious privileged process execution",
                "Executable " + event.getExecutable() + " executed by " + event.getUsername(),
                "HIGH",85,"RUNTIME","runtime:"+event.getExecId()+":"+event.getUsername());
        }
        return null;
    }

    @Transactional
    public SecurityIncident detectNetwork(NetworkEvent event){
        Integer port=event.getDestinationPort();
        if(allowlist!=null){
            var policy=allowlist.findAll();
            boolean allowed=policy.isEmpty()||policy.stream().anyMatch(a->a.isEnabled()
                &&a.getDestination().equals(event.getDestinationAddress())
                &&(a.getDestinationPort()==null||a.getDestinationPort().equals(port)));
            if(!allowed){
                return create("Destination outside network allowlist",
                    "Connection to " + event.getDestinationAddress() + ":" + port,
                    "HIGH",80,"NETWORK","network:"+event.getDestinationAddress()+":"+port);
            }
        }
        if(assessNetworkPort(port)==Assessment.MATCH){
            return create("Suspicious outbound connection",
                "Connection to " + event.getDestinationAddress() + ":" + port,
                "HIGH",78,"NETWORK","network:"+event.getDestinationAddress()+":"+port);
        }
        return null;
    }

    public enum Assessment { MATCH, NO_MATCH, INSUFFICIENT_EVIDENCE }

    public static Assessment assessRuntimeExecutable(String executable){
        if(executable==null||executable.isBlank()) return Assessment.INSUFFICIENT_EVIDENCE;
        String lower=executable.toLowerCase(java.util.Locale.ROOT);
        return lower.contains("nc ")||lower.endsWith("/bash")||lower.endsWith("\\bash")||lower.contains("powershell")
            ?Assessment.MATCH:Assessment.NO_MATCH;
    }

    public static Assessment assessNetworkPort(Integer port){
        if(port==null||port<1||port>65535) return Assessment.INSUFFICIENT_EVIDENCE;
        return port==4444||port==3389||port==23||port==1337?Assessment.MATCH:Assessment.NO_MATCH;
    }

    public static boolean outsideList(String configured,String observed){
        return configured!=null&&!configured.isBlank()&&observed!=null
            &&java.util.Arrays.stream(configured.split(",")).map(String::trim).noneMatch(observed::equals);
    }

    @Transactional
    public SecurityIncident detectWorkflowTampering(String workflowName,String detail){
        return create("Workflow definition tampering",
            workflowName + ": " + detail,"CRITICAL",92,"WORKFLOW","workflow:"+workflowName);
    }

    @Transactional
    public SecurityIncident detectAuth(String account,String sourceHost){
        if(authenticationEvents!=null){
            var history=authenticationEvents.findByAccountOrderByObservedAtDesc(account);
            long recentFailures=history.stream()
                .filter(e->"FAILED".equalsIgnoreCase(e.getOutcome()))
                .filter(e->Duration.between(e.getObservedAt(),Instant.now()).toMinutes()<=15)
                .count();
            boolean sourceChanged=history.stream()
                .limit(10).anyMatch(e->!sourceHost.equals(e.getSourceHost()));
            if(recentFailures>=5||sourceChanged){
                return create("Abnormal service-account authentication",
                    "Account " + account + " had source changes or " + recentFailures + " failures in 15 minutes",
                    "HIGH",84,"AUTHENTICATION","auth:"+account+":"+sourceHost);
            }
        }
        if("service-batch".equalsIgnoreCase(account)&&!"10.10.1.10".equals(sourceHost)){
            return create("Suspicious service-account authentication",
                "Account " + account + " authenticated from unexpected host " + sourceHost,
                "HIGH",82,"AUTHENTICATION","auth:"+account+":"+sourceHost);
        }
        return null;
    }

    private SecurityIncident create(String title,String detail,String severity,int risk,String kind){
        return create(title,detail,severity,risk,kind,"rule:"+title);
    }
    private SecurityIncident create(String title,String detail,String severity,int risk,String kind,String correlationKey){
        var existing=incidents.findFirstByCorrelationKeyAndStatusOrderByCreatedAtDesc(correlationKey,"OPEN");
        if(existing.isPresent()){
            SecurityIncident incident=existing.get();
            incidentEvents.save(new IncidentEvent(incident,"CORRELATED_EVIDENCE",detail,"SYSTEM"));
            return incident;
        }
        SecurityIncident incident=new SecurityIncident(title,detail,severity,risk);
        incident.setCorrelationKey(correlationKey);
        incidents.save(incident);
        incidentEvents.save(new IncidentEvent(incident,"DETECTION",detail,"SYSTEM"));
        audit.save(new AuditLog("SYSTEM","DETECTION_CREATED",title+" ["+kind+"]"));
        return incident;
    }
}
