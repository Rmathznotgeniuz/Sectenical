package com.sectenical.telemetry;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sectenical.detection.DetectionEngine;
import com.sectenical.common.EventOrigin;
import com.sectenical.network.*;
import com.sectenical.runtime.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Service
public class TelemetryIngestionService {
    private static final Logger log=LoggerFactory.getLogger(TelemetryIngestionService.class);
    private final ObjectMapper mapper;
    private final TelemetryEventRepository telemetry;
    private final RuntimeEventRepository runtime;
    private final NetworkEventRepository network;
    private final DetectionEngine detection;

    public TelemetryIngestionService(ObjectMapper mapper,TelemetryEventRepository telemetry,
                                     RuntimeEventRepository runtime,NetworkEventRepository network,
                                     DetectionEngine detection){
        this.mapper=mapper;this.telemetry=telemetry;this.runtime=runtime;this.network=network;this.detection=detection;
    }

    @Transactional
    public boolean ingest(String source,String sourceId,String rawJson){
        if(sourceId!=null&&telemetry.findBySourceId(sourceId).isPresent()) return false;
        JsonNode root;
        try{
            root=rawJson==null?null:mapper.readTree(rawJson);
        }catch(JsonProcessingException ex){
            root=null;
        }
        if(root==null||!root.isObject()){
            log.warn("Rejected malformed telemetry event");
            telemetry.save(new TelemetryEvent(source,sourceId,"malformed_json",null,"Malformed telemetry"));
            return false;
        }
        JsonNode process=event(root,"process_exec");
        JsonNode tcp=event(root,"process_connect");
        JsonNode exit=event(root,"process_exit");
        String eventType=process.isObject()?"process_exec":tcp.isObject()?"process_connect":exit.isObject()?"process_exit":"unknown";
        String safePayload=sanitizePayload(root);
        if(safePayload.length()>4000) safePayload=safePayload.substring(0,4000);
        telemetry.save(new TelemetryEvent(source,sourceId,eventType,safePayload,"Tetragon event: "+eventType));
        RuntimeEvent correlatedProcess=null;
        if(process.isObject()){
            JsonNode proc=process.path("process");
            String execId=text(proc,"exec_id");
            if(execId==null) execId=text(process,"exec_id");
            RuntimeEvent re=new RuntimeEvent(execId,longValue(proc,"pid"),longValue(proc,"ppid"),
                text(proc,"binary"),redact(text(proc,"arguments")),text(proc,"uid"),text(root,"node_name"));
            if(source!=null&&source.startsWith("TETRAGON:")) re.setOrigin(EventOrigin.TETRAGON_API);
            runtime.save(re);
            correlatedProcess=re;
            detection.detectRuntime(re);
        }
        if(tcp.isObject()){
            JsonNode sock=tcp.path("sock").path("addr");
            NetworkEvent ne=new NetworkEvent(text(sock,"ip"),intValue(sock,"port"),text(tcp,"protocol"),"OUTBOUND");
            if(source!=null&&source.startsWith("TETRAGON:")) ne.setOrigin(EventOrigin.TETRAGON_API);
            if(correlatedProcess!=null) ne.setProcess(correlatedProcess);
            network.save(ne);
            detection.detectNetwork(ne);
        }
        return true;
    }

    private JsonNode event(JsonNode root,String name){
        JsonNode node=root.path(name);
        return node.isMissingNode()?root.path("event").path(name):node;
    }

    private String sanitizePayload(JsonNode root){
        JsonNode sanitized=root.deepCopy();
        redactNode(sanitized);
        try {
            return mapper.writeValueAsString(sanitized);
        } catch(JsonProcessingException ex) {
            throw new IllegalStateException("Could not serialize sanitized telemetry",ex);
        }
    }

    private void redactNode(JsonNode node){
        if(node.isObject()){
            ObjectNode object=(ObjectNode)node;
            object.properties().forEach(entry->{
                String key=entry.getKey();
                JsonNode value=entry.getValue();
                if(key.matches("(?i)password|passwd|secret|token|authorization")) object.put(key,"<redacted>");
                else if(value.isTextual()) object.put(key,redact(value.textValue()));
                else redactNode(value);
            });
        }else if(node.isArray()){
            ArrayNode array=(ArrayNode)node;
            for(int i=0;i<array.size();i++){
                JsonNode value=array.get(i);
                if(value.isTextual()) array.set(i,mapper.getNodeFactory().textNode(redact(value.textValue())));
                else redactNode(value);
            }
        }
    }
    private String redact(String value){
        if(value==null)return null;
        return value.replaceAll("(?i)(password|passwd|secret|token|authorization)=[^\\s]+","$1=<redacted>");
    }
    private String text(JsonNode n,String f){return n.has(f)?n.path(f).asText(null):null;}
    private Long longValue(JsonNode n,String f){return n.has(f)?n.path(f).asLong():null;}
    private Integer intValue(JsonNode n,String f){return n.has(f)?n.path(f).asInt():null;}
}
