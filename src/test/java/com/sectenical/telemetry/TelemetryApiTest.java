package com.sectenical.telemetry;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class TelemetryApiTest {
    @Test
    void exitRetriesUseAStableKeyDistinctFromTheExecutionKey() {
        TelemetryIngestionService ingestion=mock(TelemetryIngestionService.class);
        HttpServletRequest request=mock(HttpServletRequest.class);
        when(request.getHeader("X-Sectenical-Source-Id")).thenReturn("node");
        TelemetryApi api=new TelemetryApi(ingestion,new ObjectMapper());
        String exit="{\"process_exit\":{\"process\":{\"exec_id\":\"x\"}}}";
        api.ingestTetragon("{\"process_exec\":{\"process\":{\"exec_id\":\"x\"}}}",request);
        api.ingestTetragon(exit,request);
        api.ingestTetragon(exit,request);
        var ids=org.mockito.ArgumentCaptor.forClass(String.class);
        verify(ingestion,times(3)).ingest(eq("TETRAGON:node"),ids.capture(),anyString());
        assertEquals("node:x",ids.getAllValues().get(0));
        assertNotEquals(ids.getAllValues().get(0),ids.getAllValues().get(1));
        assertEquals(ids.getAllValues().get(1),ids.getAllValues().get(2));
    }
}
