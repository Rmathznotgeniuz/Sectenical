package com.sectenical.security;

import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class TelemetryApiKeyFilterTest {
    @Test
    void missingTokenReturnsDirectUnauthorizedResponse() throws Exception {
        TelemetryApiKeyFilter filter=new TelemetryApiKeyFilter("machine-secret");
        MockHttpServletRequest request=new MockHttpServletRequest("POST","/api/telemetry/tetragon");
        MockHttpServletResponse response=new MockHttpServletResponse();
        FilterChain chain=mock(FilterChain.class);
        filter.doFilter(request,response,chain);
        assertEquals(401,response.getStatus());
        assertTrue(java.util.Optional.ofNullable(response.getContentType()).orElse("").startsWith("application/json"));
        assertEquals("{\"accepted\":false,\"reason\":\"invalid_telemetry_credentials\"}",response.getContentAsString());
        assertNull(response.getErrorMessage());
        verifyNoInteractions(chain);
    }

    @Test
    void validTokenIsAccepted() throws Exception {
        TelemetryApiKeyFilter filter=new TelemetryApiKeyFilter("machine-secret");
        MockHttpServletRequest request=new MockHttpServletRequest("POST","/api/telemetry/tetragon");
        request.addHeader("X-Sectenical-Telemetry-Key","machine-secret");
        MockHttpServletResponse response=new MockHttpServletResponse();
        FilterChain chain=mock(FilterChain.class);
        try{
            filter.doFilter(request,response,chain);
            verify(chain).doFilter(request,response);
            assertTrue(SecurityContextHolder.getContext().getAuthentication().getAuthorities().stream()
                .anyMatch(authority->"ROLE_TELEMETRY".equals(authority.getAuthority())));
        }finally{
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void blankConfiguredTokenReturnsDirectServiceUnavailableResponse() throws Exception {
        TelemetryApiKeyFilter filter=new TelemetryApiKeyFilter("");
        MockHttpServletRequest request=new MockHttpServletRequest("POST","/api/telemetry/tetragon");
        MockHttpServletResponse response=new MockHttpServletResponse();
        FilterChain chain=mock(FilterChain.class);
        filter.doFilter(request,response,chain);
        assertEquals(503,response.getStatus());
        assertTrue(java.util.Optional.ofNullable(response.getContentType()).orElse("").startsWith("application/json"));
        assertEquals("{\"accepted\":false,\"reason\":\"telemetry_token_not_configured\"}",response.getContentAsString());
        assertNull(response.getErrorMessage());
        verifyNoInteractions(chain);
    }
}
