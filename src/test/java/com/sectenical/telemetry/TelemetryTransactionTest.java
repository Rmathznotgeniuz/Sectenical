package com.sectenical.telemetry;

import com.sectenical.detection.DetectionEngine;
import com.sectenical.runtime.RuntimeEventRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@SpringBootTest
class TelemetryTransactionTest {
    @Autowired TelemetryIngestionService ingestion;
    @Autowired TelemetryEventRepository telemetry;
    @Autowired RuntimeEventRepository runtime;
    @MockitoBean DetectionEngine detection;

    @Test
    void detectionFailureRollsBackTelemetryAndRuntimeRecords() {
        long before=runtime.count();
        doThrow(new IllegalStateException("detection unavailable")).when(detection).detectRuntime(any());
        assertThrows(IllegalStateException.class,()->ingestion.ingest("TETRAGON:test","transaction-test",
            "{\"process_exec\":{\"process\":{\"exec_id\":\"transaction-test\"}}}"));
        assertTrue(telemetry.findBySourceId("transaction-test").isEmpty());
        assertEquals(before,runtime.count());
    }
}
