package com.sectenical.detection;

import com.sectenical.audit.AuditLogRepository;
import com.sectenical.incident.*;
import com.sectenical.network.NetworkEvent;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class DetectionEngineTest {
    @Test
    void suspiciousPortCreatesIncident() {
        SecurityIncidentRepository incidents=mock(SecurityIncidentRepository.class);
        IncidentEventRepository events=mock(IncidentEventRepository.class);
        when(incidents.findTop20ByOrderByCreatedAtDesc()).thenReturn(List.of());
        DetectionEngine engine=new DetectionEngine(incidents,events,mock(DetectionRuleRepository.class),mock(AuditLogRepository.class));
        NetworkEvent event=new NetworkEvent("185.220.101.42",4444,"tcp","OUTBOUND");
        assertNotNull(engine.detectNetwork(event));
        verify(incidents).save(argThat(i->i.getRiskScore()==78));
    }

    @Test
    void duplicateOpenIncidentIsSuppressed() {
        SecurityIncidentRepository incidents=mock(SecurityIncidentRepository.class);
        SecurityIncident open=new SecurityIncident("Suspicious outbound connection","existing","HIGH",78);
        open.setCorrelationKey("network:1.1.1.1:4444");
        when(incidents.findFirstByCorrelationKeyAndStatusOrderByCreatedAtDesc(
            "network:1.1.1.1:4444","OPEN")).thenReturn(java.util.Optional.of(open));
        DetectionEngine engine=new DetectionEngine(incidents,mock(IncidentEventRepository.class),
            mock(DetectionRuleRepository.class),mock(AuditLogRepository.class));
        assertSame(open,engine.detectNetwork(new NetworkEvent("1.1.1.1",4444,"tcp","OUTBOUND")));
    }

    @Test
    void readOnlyAssessmentsDistinguishMissingEvidenceFromNoMatch() {
        assertEquals(DetectionEngine.Assessment.MATCH,DetectionEngine.assessRuntimeExecutable("/bin/bash"));
        assertEquals(DetectionEngine.Assessment.NO_MATCH,DetectionEngine.assessRuntimeExecutable("/usr/bin/date"));
        assertEquals(DetectionEngine.Assessment.INSUFFICIENT_EVIDENCE,DetectionEngine.assessRuntimeExecutable(null));
        assertEquals(DetectionEngine.Assessment.MATCH,DetectionEngine.assessNetworkPort(4444));
        assertEquals(DetectionEngine.Assessment.NO_MATCH,DetectionEngine.assessNetworkPort(443));
        assertEquals(DetectionEngine.Assessment.INSUFFICIENT_EVIDENCE,DetectionEngine.assessNetworkPort(0));
    }
}
