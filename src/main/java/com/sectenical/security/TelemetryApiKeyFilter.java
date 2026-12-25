package com.sectenical.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;

@Component
public class TelemetryApiKeyFilter extends OncePerRequestFilter {
    private final String configuredToken;
    private final Map<String,String> sourceCredentials;
    public TelemetryApiKeyFilter(String configuredToken){
        this(configuredToken,"");
    }
    @Autowired
    public TelemetryApiKeyFilter(@Value("${SECTENICAL_TELEMETRY_API_TOKEN:}") String configuredToken,
                                 @Value("${SECTENICAL_TELEMETRY_CREDENTIALS:}") String sourceCredentials){
        this.configuredToken=configuredToken;
        this.sourceCredentials=new HashMap<>();
        if(sourceCredentials!=null&&!sourceCredentials.isBlank()){
            for(String entry:sourceCredentials.split(",")){
                String[] pair=entry.split("=",2);
                if(pair.length==2&&!pair[0].isBlank()&&!pair[1].isBlank())
                    this.sourceCredentials.put(pair[0].trim(),pair[1].trim());
            }
        }
    }
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request){
        return !request.getRequestURI().startsWith("/api/telemetry/");
    }
    @Override
    protected void doFilterInternal(HttpServletRequest request,HttpServletResponse response,FilterChain chain)
        throws ServletException,IOException {
        if(configuredToken.isBlank()){
            writeError(response,HttpServletResponse.SC_SERVICE_UNAVAILABLE,"telemetry_token_not_configured");
            return;
        }
        String supplied=request.getHeader("X-Sectenical-Telemetry-Key");
        String source=request.getHeader("X-Sectenical-Source-Id");
        boolean valid;
        if(!sourceCredentials.isEmpty()){
            String expected=sourceCredentials.get(source);
            valid=expected!=null&&supplied!=null&&MessageDigest.isEqual(
                supplied.getBytes(StandardCharsets.UTF_8),
                expected.getBytes(StandardCharsets.UTF_8));
        }else{
            valid=supplied!=null&&MessageDigest.isEqual(
                supplied.getBytes(StandardCharsets.UTF_8),
                configuredToken.getBytes(StandardCharsets.UTF_8));
        }
        if(!valid){
            writeError(response,HttpServletResponse.SC_UNAUTHORIZED,"invalid_telemetry_credentials");
            return;
        }
        var authentication=new UsernamePasswordAuthenticationToken(
            "telemetry-agent","",List.of(new SimpleGrantedAuthority("ROLE_TELEMETRY")));
        SecurityContextHolder.getContext().setAuthentication(authentication);
        chain.doFilter(request,response);
    }

    private void writeError(HttpServletResponse response,int status,String reason) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"accepted\":false,\"reason\":\""+reason+"\"}");
    }
}
