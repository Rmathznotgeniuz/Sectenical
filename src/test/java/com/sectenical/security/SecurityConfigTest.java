package com.sectenical.security;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import com.sectenical.telemetry.TelemetryIngestionService;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;

@SpringBootTest(properties="SECTENICAL_TELEMETRY_API_TOKEN=integration-test-token")
@AutoConfigureMockMvc
class SecurityConfigTest {
    @Autowired MockMvc mvc;
    @MockitoBean TelemetryIngestionService ingestion;

    @Test void loginPageIsPublic() throws Exception {
        mvc.perform(get("/login")).andExpect(status().isOk())
            .andExpect(content().string(containsString("src=\"/images/sectenical-logo.png\"")))
            .andExpect(content().string(containsString("href=\"/images/sectenical-logo.png\"")));
    }
    @Test void logoIsPublic() throws Exception {
        mvc.perform(get("/images/sectenical-logo.png")).andExpect(status().isOk())
            .andExpect(content().contentType("image/png"));
    }
    @Test void overviewRequiresAuthentication() throws Exception {
        mvc.perform(get("/")).andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("http://localhost/login"));
    }
    @Test void analystCanReadOverview() throws Exception {
        mvc.perform(get("/").with(user("analyst").roles("SECURITY_ANALYST"))).andExpect(status().isOk())
            .andExpect(content().string(containsString("src=\"/images/sectenical-logo.png\"")))
            .andExpect(content().string(containsString("href=\"/images/sectenical-logo.png\"")));
    }
    @Test void unauthenticatedTelemetryReturnsUnauthorizedNotLoginRedirect() throws Exception {
        mvc.perform(post("/api/telemetry/tetragon")
                .contentType(APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isUnauthorized())
            .andExpect(header().doesNotExist("Location"))
            .andExpect(content().contentTypeCompatibleWith(APPLICATION_JSON))
            .andExpect(content().json("{\"accepted\":false,\"reason\":\"invalid_telemetry_credentials\"}"));
        verifyNoInteractions(ingestion);
    }
    @Test void validTelemetryTokenReachesController() throws Exception {
        when(ingestion.ingest(eq("TETRAGON:kali-node-1"),anyString(),eq("{}"))).thenReturn(true);
        mvc.perform(post("/api/telemetry/tetragon")
                .contentType(APPLICATION_JSON)
                .header("X-Sectenical-Telemetry-Key","integration-test-token")
                .header("X-Sectenical-Source-Id","kali-node-1")
                .content("{}"))
            .andExpect(status().isOk())
            .andExpect(content().json("{\"accepted\":true}"));
        verify(ingestion).ingest(eq("TETRAGON:kali-node-1"),anyString(),eq("{}"));
    }
}
