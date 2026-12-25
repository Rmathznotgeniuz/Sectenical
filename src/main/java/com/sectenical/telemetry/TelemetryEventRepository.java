package com.sectenical.telemetry;
import jakarta.persistence.QueryHint;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.QueryHints;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
public interface TelemetryEventRepository extends JpaRepository<TelemetryEvent,Long>{
    Optional<TelemetryEvent> findBySourceId(String sourceId);
    @QueryHints(@QueryHint(name="jakarta.persistence.query.timeout",value="5000"))
    List<TelemetryEvent> findBySourceAndEventTypeAndObservedAtBetweenOrderByObservedAtDesc(
        String source,String eventType,Instant from,Instant to,Pageable pageable);
}
