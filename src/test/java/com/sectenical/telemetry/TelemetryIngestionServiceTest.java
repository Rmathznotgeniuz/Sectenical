package com.sectenical.telemetry;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sectenical.detection.DetectionEngine;
import com.sectenical.network.NetworkEventRepository;
import com.sectenical.runtime.RuntimeEventRepository;
import com.sectenical.common.EventOrigin;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class TelemetryIngestionServiceTest {
    @Test
    void malformedJsonIsRecordedSafely() {
        TelemetryEventRepository telemetry=mock(TelemetryEventRepository.class);
        TelemetryIngestionService service=new TelemetryIngestionService(new ObjectMapper(),telemetry,
            mock(RuntimeEventRepository.class),mock(NetworkEventRepository.class),mock(DetectionEngine.class));
        assertFalse(service.ingest("TETRAGON","bad-event","{\"password\":\"secret"));
        verify(telemetry).save(argThat(event->"malformed_json".equals(event.getEventType()) && event.getPayloadJson()==null));
    }

    @Test
    void duplicateExecIdIsNotIngestedTwice() {
        TelemetryEventRepository telemetry=mock(TelemetryEventRepository.class);
        TelemetryEvent existing=new TelemetryEvent("TETRAGON","exec-1","process_exec","{}","summary");
        when(telemetry.findBySourceId("exec-1")).thenReturn(java.util.Optional.of(existing));
        TelemetryIngestionService service=new TelemetryIngestionService(new ObjectMapper(),telemetry,
            mock(RuntimeEventRepository.class),mock(NetworkEventRepository.class),mock(DetectionEngine.class));
        assertFalse(service.ingest("TETRAGON","exec-1","{}"));
        verify(telemetry,never()).save(any());
    }

    @Test
    void recordsTetragonTransportOnNormalizedEvents() {
        RuntimeEventRepository runtime=mock(RuntimeEventRepository.class);
        NetworkEventRepository network=mock(NetworkEventRepository.class);
        TelemetryIngestionService service=new TelemetryIngestionService(new ObjectMapper(),mock(TelemetryEventRepository.class),
            runtime,network,mock(DetectionEngine.class));
        String payload="{\"node_name\":\"host\",\"process_exec\":{\"exec_id\":\"abc\",\"process\":{\"binary\":\"/bin/test\",\"pid\":1}},\"process_connect\":{\"sock\":{\"addr\":{\"ip\":\"192.0.2.1\",\"port\":443}}}}";
        assertTrue(service.ingest("TETRAGON:node","source-1",payload));
        verify(runtime).save(argThat(event->event.getOrigin()==EventOrigin.TETRAGON_API));
        verify(network).save(argThat(event->event.getOrigin()==EventOrigin.TETRAGON_API));
    }

    @Test
    void preservesNestedTetragonExecIdAndRedactsEscapedSecrets() {
        TelemetryEventRepository telemetry=mock(TelemetryEventRepository.class);
        RuntimeEventRepository runtime=mock(RuntimeEventRepository.class);
        TelemetryIngestionService service=new TelemetryIngestionService(new ObjectMapper(),telemetry,
            runtime,mock(NetworkEventRepository.class),mock(DetectionEngine.class));
        String payload="""
            {"event":{"process_exec":{"process":{"exec_id":"nested-id","pid":12,"binary":"/bin/test",
              "arguments":"token=private","password":"one\\"two","nested":[{"authorization":42}]}}}}
            """;
        assertTrue(service.ingest("TETRAGON:node","source-2",payload));
        verify(runtime).save(argThat(event->"nested-id".equals(event.getExecId())
            && "token=<redacted>".equals(event.getArguments())));
        verify(telemetry).save(argThat(event->"process_exec".equals(event.getEventType())
            && !event.getPayloadJson().contains("one")
            && !event.getPayloadJson().contains("private")
            && !event.getPayloadJson().contains("42")));
    }

    @Test
    void classifiesNestedNetworkEventsWithoutInventingRuntimeEvents() {
        TelemetryEventRepository telemetry=mock(TelemetryEventRepository.class);
        RuntimeEventRepository runtime=mock(RuntimeEventRepository.class);
        NetworkEventRepository network=mock(NetworkEventRepository.class);
        TelemetryIngestionService service=new TelemetryIngestionService(new ObjectMapper(),telemetry,
            runtime,network,mock(DetectionEngine.class));
        assertTrue(service.ingest("TETRAGON:node","source-3",
            "{\"event\":{\"process_connect\":{\"sock\":{\"addr\":{\"ip\":\"192.0.2.1\",\"port\":443}}}}}"));
        verify(telemetry).save(argThat(event->"process_connect".equals(event.getEventType())
            && "Tetragon event: process_connect".equals(event.getNormalizedSummary())));
        verify(runtime,never()).save(any());
        verify(network).save(any());
    }

    @Test
    void processingFailuresPropagateInsteadOfBeingRecordedAsMalformed() {
        TelemetryEventRepository telemetry=mock(TelemetryEventRepository.class);
        DetectionEngine detection=mock(DetectionEngine.class);
        doThrow(new IllegalStateException("detection unavailable")).when(detection).detectRuntime(any());
        TelemetryIngestionService service=new TelemetryIngestionService(new ObjectMapper(),telemetry,
            mock(RuntimeEventRepository.class),mock(NetworkEventRepository.class),detection);
        assertThrows(IllegalStateException.class,()->service.ingest("TETRAGON:node","source-4",
            "{\"process_exec\":{\"process\":{\"exec_id\":\"abc\"}}}"));
        verify(telemetry,never()).save(argThat(event->"malformed_json".equals(event.getEventType())));
    }

    @Test
    void recordsExitWithoutInventingRuntimeOrNetworkEvents() {
        TelemetryEventRepository telemetry=mock(TelemetryEventRepository.class);
        RuntimeEventRepository runtime=mock(RuntimeEventRepository.class);
        NetworkEventRepository network=mock(NetworkEventRepository.class);
        TelemetryIngestionService service=new TelemetryIngestionService(new ObjectMapper(),telemetry,runtime,network,mock(DetectionEngine.class));
        assertTrue(service.ingest("TETRAGON:node","exit-1","{\"event\":{\"process_exit\":{\"process\":{\"exec_id\":\"x\"}}}}"));
        verify(telemetry).save(argThat(event->"process_exit".equals(event.getEventType())));
        verifyNoInteractions(runtime,network);
    }
}
