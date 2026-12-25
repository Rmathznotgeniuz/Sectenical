package com.sectenical.telemetry;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import java.util.Map;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

@RestController
@RequestMapping("/api/telemetry")
public class TelemetryApi {
    private final TelemetryIngestionService ingestion;
    private final ObjectMapper mapper;
    public TelemetryApi(TelemetryIngestionService ingestion,ObjectMapper mapper){this.ingestion=ingestion;this.mapper=mapper;}

    @PostMapping("/tetragon")
    public ResponseEntity<Map<String,Object>> ingestTetragon(@RequestBody(required=false) String json,HttpServletRequest request){
        if(json==null||json.isBlank()) return ResponseEntity.badRequest().body(Map.of("accepted",false,"reason","empty_payload"));
        String source=request.getHeader("X-Sectenical-Source-Id");
        if(source==null||source.isBlank()) return ResponseEntity.badRequest().body(Map.of("accepted",false,"reason","missing_source_id"));
        ParsedEvent event=event(json);
        JsonNode id=event.value().path("process").path("exec_id");
        if(!id.isTextual()||id.textValue().isBlank()) id=event.value().path("exec_id");
        String execId=id.isTextual()?id.textValue():"";
        String sourceId=event.type().equals("process_exit")?"exit:"+sha256(source+"\0"+json)
            :(execId.isBlank()?source+"-"+sha256(json):source+":"+execId);
        boolean accepted=ingestion.ingest("TETRAGON:"+source,sourceId,json);
        return ResponseEntity.ok(Map.of("accepted",accepted));
    }
    private ParsedEvent event(String json){
        try{
            JsonNode root=mapper.readTree(json);
            if(root==null||!root.isObject()) return new ParsedEvent("",mapper.getNodeFactory().missingNode());
            for(String type:new String[]{"process_exec","process_connect","process_exit"}){
                JsonNode found=root.path(type);
                if(found.isMissingNode()) found=root.path("event").path(type);
                if(found.isObject()) return new ParsedEvent(type,found);
            }
        }catch(JsonProcessingException ex){
            return new ParsedEvent("",mapper.getNodeFactory().missingNode());
        }
        return new ParsedEvent("",mapper.getNodeFactory().missingNode());
    }
    private record ParsedEvent(String type,JsonNode value){}
    private String sha256(String value){
        try{
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder out=new StringBuilder();
            for(byte b:digest) out.append(String.format("%02x",b));
            return out.toString();
        }catch(NoSuchAlgorithmException ex){throw new IllegalStateException("SHA-256 unavailable",ex);}
    }
}
