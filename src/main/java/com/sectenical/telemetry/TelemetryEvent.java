package com.sectenical.telemetry;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;
import java.time.Instant;

@Entity @Table(name="telemetry_events", indexes=@Index(name="idx_telemetry_source_id", columnList="sourceId", unique=false))
public class TelemetryEvent extends BaseEntity {
    @Column(nullable=false) private String source;
    @Column(unique=true) private String sourceId;
    @Column(nullable=false) private String eventType;
    @Column(nullable=false) private Instant observedAt = Instant.now();
    @Column(length=4000) private String payloadJson;
    @Column(length=1000) private String normalizedSummary;
    protected TelemetryEvent(){}
    public TelemetryEvent(String source,String sourceId,String eventType,String payloadJson,String summary){
        this.source=source; this.sourceId=sourceId; this.eventType=eventType; this.payloadJson=payloadJson; this.normalizedSummary=summary;
    }
    public String getSource(){return source;} public String getSourceId(){return sourceId;}
    public String getEventType(){return eventType;} public Instant getObservedAt(){return observedAt;}
    public String getPayloadJson(){return payloadJson;} public String getNormalizedSummary(){return normalizedSummary;}
}
