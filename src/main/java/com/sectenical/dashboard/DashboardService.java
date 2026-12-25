package com.sectenical.dashboard;

import com.sectenical.authentication.AuthenticationEvent;
import com.sectenical.common.EventOrigin;
import com.sectenical.incident.SecurityIncident;
import com.sectenical.network.NetworkEvent;
import com.sectenical.runtime.RuntimeEvent;
import com.sectenical.workflow.WorkflowExecution;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Tuple;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

@Service
public class DashboardService {
    public record Sources(long tetragonApi, long simulated, long unknown) {
        public long total() { return tetragonApi + simulated + unknown; }
    }
    public record Host(String name, EventOrigin origin, Instant lastSeen) {}
    public record Snapshot(long incidentCount, long activeIncidents, long criticalActive, long highActive,
        long severityCritical, long severityHigh, long severityMedium, long severityLow,
        long workflowCount, long runningExecutions, long failedExecutions, Sources runningSources, Sources failedSources,
        Sources runtimeSources, Sources networkSources, Sources authSources, long monitoredHosts,
        long telemetryCount, long processExecRecords, long malformedRecords, long otherRecords,
        long tetragonRecords, Instant lastTetragonRecord, long failedAuthentications,
        long privilegeIncidents, long authenticationIncidents, long networkIncidents, Long pendingResponses, Long unapprovedWorkflows,
        List<SecurityIncident> incidents, List<WorkflowExecution> executions, List<RuntimeEvent> runtimeEvents,
        List<AuthenticationEvent> authenticationEvents, List<NetworkEvent> networkEvents, List<Host> hosts) {}

    private final EntityManager entityManager;
    public DashboardService(EntityManager entityManager) { this.entityManager = entityManager; }

    @Transactional(readOnly=true)
    public Snapshot load(Instant from, Instant until, boolean includeApprovals) {
        long incidentCount=0, active=0, criticalActive=0, highActive=0;
        long critical=0, high=0, medium=0, low=0;
        for (Tuple row : tuples("select i.severity as severity, i.status as status, count(i) as total from SecurityIncident i where i.createdAt >= :from and i.createdAt < :until group by i.severity, i.status", from, until)) {
            long n=row.get("total",Long.class);
            String severity=row.get("severity",String.class), status=row.get("status",String.class);
            incidentCount+=n;
            boolean open="OPEN".equalsIgnoreCase(status)||"INVESTIGATING".equalsIgnoreCase(status);
            if(open) active+=n;
            if("CRITICAL".equalsIgnoreCase(severity)){critical+=n;if(open)criticalActive+=n;}
            else if("HIGH".equalsIgnoreCase(severity)){high+=n;if(open)highActive+=n;}
            else if("MEDIUM".equalsIgnoreCase(severity))medium+=n;
            else if("LOW".equalsIgnoreCase(severity))low+=n;
        }
        Map<EventOrigin,Long> runningByOrigin=new EnumMap<>(EventOrigin.class),failedByOrigin=new EnumMap<>(EventOrigin.class);
        for(Tuple row:tuples("select e.status as status, e.origin as origin, count(e) as total from WorkflowExecution e where e.startedAt >= :from and e.startedAt < :until group by e.status, e.origin",from,until)){
            String status=row.get("status",String.class);
            EventOrigin origin=row.get("origin",EventOrigin.class);
            if("RUNNING".equalsIgnoreCase(status))runningByOrigin.merge(origin,row.get("total",Long.class),Long::sum);
            if("FAILED".equalsIgnoreCase(status))failedByOrigin.merge(origin,row.get("total",Long.class),Long::sum);
        }
        Sources runningSources=breakdown(runningByOrigin),failedSources=breakdown(failedByOrigin);
        Sources runtimeSources=sources("RuntimeEvent","observedAt",from,until);
        Sources networkSources=sources("NetworkEvent","observedAt",from,until);
        Sources authSources=sources("AuthenticationEvent","observedAt",from,until);
        long hostCount=count("select count(distinct r.hostName) from RuntimeEvent r where r.observedAt >= :from and r.observedAt < :until and r.hostName is not null and trim(r.hostName) <> ''",from,until);
        long telemetryCount=0,processExec=0,malformed=0;
        for(Tuple row:tuples("select t.eventType as kind, count(t) as total from TelemetryEvent t where t.observedAt >= :from and t.observedAt < :until group by t.eventType",from,until)){
            long n=row.get("total",Long.class);telemetryCount+=n;
            String kind=row.get("kind",String.class);
            if("process_exec".equals(kind))processExec+=n;
            if("malformed_json".equals(kind))malformed+=n;
        }
        Tuple api=entityManager.createQuery("select count(t) as total, max(t.observedAt) as latest from TelemetryEvent t where t.observedAt >= :from and t.observedAt < :until and (t.source = 'TETRAGON' or t.source like 'TETRAGON:%')",Tuple.class)
            .setParameter("from",from).setParameter("until",until).getSingleResult();
        long failedAuth=count("select count(a) from AuthenticationEvent a where a.observedAt >= :from and a.observedAt < :until and upper(a.outcome) = 'FAILED'",from,until);
        long privilege=count("select count(i) from SecurityIncident i where i.createdAt >= :from and i.createdAt < :until and (i.correlationKey like 'privilege:%' or i.correlationKey like 'privilege-host:%')",from,until);
        long authentication=count("select count(i) from SecurityIncident i where i.createdAt >= :from and i.createdAt < :until and i.correlationKey like 'auth:%'",from,until);
        long networkIncidents=count("select count(i) from SecurityIncident i where i.createdAt >= :from and i.createdAt < :until and i.correlationKey like 'network:%'",from,until);
        Long pending=includeApprovals?count("select count(r) from ResponseAction r where r.createdAt >= :from and r.createdAt < :until and r.status = 'REQUESTED'",from,until):null;
        Long unapproved=includeApprovals?entityManager.createQuery("select count(w) from Workflow w where w.approved = false",Long.class).getSingleResult():null;
        List<Host> hosts=entityManager.createQuery("select new com.sectenical.dashboard.DashboardService$Host(r.hostName, r.origin, max(r.observedAt)) from RuntimeEvent r where r.observedAt >= :from and r.observedAt < :until and r.hostName is not null and trim(r.hostName) <> '' group by r.hostName, r.origin order by max(r.observedAt) desc",Host.class)
            .setParameter("from",from).setParameter("until",until).setMaxResults(8).getResultList();
        return new Snapshot(incidentCount,active,criticalActive,highActive,critical,high,medium,low,
            entityManager.createQuery("select count(w) from Workflow w",Long.class).getSingleResult(),runningSources.total(),failedSources.total(),runningSources,failedSources,
            runtimeSources,networkSources,authSources,hostCount,telemetryCount,processExec,malformed,telemetryCount-processExec-malformed,
            api.get("total",Long.class),api.get("latest",Instant.class),failedAuth,privilege,authentication,networkIncidents,pending,unapproved,
            recent("select i from SecurityIncident i where i.createdAt >= :from and i.createdAt < :until order by i.createdAt desc, i.id desc",SecurityIncident.class,from,until),
            recent("select e from WorkflowExecution e join fetch e.workflow where e.startedAt >= :from and e.startedAt < :until order by e.startedAt desc, e.id desc",WorkflowExecution.class,from,until),
            recent("select r from RuntimeEvent r where r.observedAt >= :from and r.observedAt < :until order by r.observedAt desc, r.id desc",RuntimeEvent.class,from,until),
            recent("select a from AuthenticationEvent a where a.observedAt >= :from and a.observedAt < :until order by a.observedAt desc, a.id desc",AuthenticationEvent.class,from,until),
            recent("select n from NetworkEvent n where n.observedAt >= :from and n.observedAt < :until order by n.observedAt desc, n.id desc",NetworkEvent.class,from,until),hosts);
    }
    private List<Tuple> tuples(String query,Instant from,Instant until){
        return entityManager.createQuery(query,Tuple.class).setParameter("from",from).setParameter("until",until).getResultList();
    }
    private long count(String query,Instant from,Instant until){
        return entityManager.createQuery(query,Long.class).setParameter("from",from).setParameter("until",until).getSingleResult();
    }
    private Sources sources(String entity,String time,Instant from,Instant until){
        Map<EventOrigin,Long> counts=new EnumMap<>(EventOrigin.class);
        for(Tuple row:tuples("select e.origin as origin, count(e) as total from "+entity+" e where e."+time+" >= :from and e."+time+" < :until group by e.origin",from,until))
            counts.put(row.get("origin",EventOrigin.class),row.get("total",Long.class));
        return breakdown(counts);
    }
    private Sources breakdown(Map<EventOrigin,Long> counts){
        return new Sources(counts.getOrDefault(EventOrigin.TETRAGON_API,0L),counts.getOrDefault(EventOrigin.SIMULATED,0L),counts.getOrDefault(EventOrigin.UNKNOWN,0L));
    }
    private <T> List<T> recent(String query,Class<T> type,Instant from,Instant until){
        return entityManager.createQuery(query,type).setParameter("from",from).setParameter("until",until).setMaxResults(8).getResultList();
    }
}
