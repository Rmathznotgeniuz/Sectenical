package com.sectenical.workflow;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class WorkflowDefinitionValidatorTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final WorkflowDefinitionValidator validator = new WorkflowDefinitionValidator(mapper);

    private ObjectNode node(String id, String type) {
        ObjectNode node = mapper.createObjectNode();
        node.put("id", id).put("type", type).put("label", type).put("x", 10).put("y", 20);
        ObjectNode config = node.putObject("config");
        for (var field : validator.schemasByType().get(type)) {
            String value = switch (field.kind()) {
                case "select" -> field.options().get(0);
                case "number" -> "30";
                default -> "example";
            };
            if (List.of("executablePath", "scriptPath", "workingDirectory").contains(field.key()) ||
                (type.equals("File Operation") && List.of("source", "destination").contains(field.key()))) value = "/tmp/example";
            if (field.key().equals("exitCodes")) value = "0, 1";
            if (field.key().equals("scriptContent")) value = "";
            config.put(field.key(), value);
        }
        return node;
    }

    private ObjectNode graph(String type) {
        ObjectNode graph = mapper.createObjectNode();
        ArrayNode nodes = graph.putArray("nodes");
        nodes.add(node("start", type.equals("Tetragon Event Trigger") ? type : "Start"));
        ArrayNode edges = graph.putArray("connections");
        if (type.equals("Start") || type.equals("Tetragon Event Trigger") || type.equals("End")) {
            nodes.add(node("end", "End"));
            edges.addObject().put("source", "start").put("target", "end").put("output", "next");
            return graph;
        }
        nodes.add(node("middle", type));
        edges.addObject().put("source", "start").put("target", "middle").put("output", "next");
        List<String> outputs = switch (type) {
            case "Conditional Branch" -> List.of("true", "false");
            case "Approval" -> List.of("approved", "rejected");
            case "Security Check" -> List.of("pass", "fail");
            default -> List.of("next");
        };
        for (String output : outputs) {
            String endId = "end_" + output;
            nodes.add(node(endId, "End"));
            edges.addObject().put("source", "middle").put("target", endId).put("output", output);
        }
        return graph;
    }

    @Test
    void everyComponentHasAValidConfigurationAndRejectsMissingRequiredFields() {
        for (String type : validator.schemasByType().keySet()) {
            ObjectNode graph = graph(type);
            assertEquals(List.of(), validator.validate(graph.toString(), true), type);
            ObjectNode target = null;
            for (var node : graph.path("nodes")) if (node.path("type").asText().equals(type)) target = (ObjectNode) node;
            assertNotNull(target);
            var required = validator.schemasByType().get(type).stream().filter(WorkflowDefinitionValidator.Field::required).findFirst().orElseThrow();
            ((ObjectNode) target.path("config")).remove(required.key());
            assertTrue(validator.validate(graph.toString(), true).stream().anyMatch(i -> required.key().equals(i.field())), type);
        }
    }

    @Test
    void detectsBrokenBranchesCyclesAndDisconnectedNodes() {
        ObjectNode graph = graph("Conditional Branch");
        ((ArrayNode) graph.path("connections")).remove(2);
        List<WorkflowDefinitionValidator.Issue> issues = validator.validate(graph.toString(), true);
        assertTrue(issues.stream().anyMatch(i -> i.message().contains("false output")));
        assertTrue(issues.stream().anyMatch(i -> i.message().contains("disconnected")));

        graph = graph("Execute Process");
        ((ArrayNode) graph.path("connections")).addObject().put("source", "middle").put("target", "middle").put("output", "next");
        assertTrue(validator.validate(graph.toString(), false).stream().anyMatch(i -> i.message().contains("Invalid connection")));

        ObjectNode cycle = graph("Execute Process");
        ((ArrayNode) cycle.path("nodes")).add(node("extra", "Execute Process"));
        ArrayNode edges = (ArrayNode) cycle.path("connections");
        edges.remove(1);
        edges.addObject().put("source", "middle").put("target", "extra").put("output", "next");
        edges.addObject().put("source", "extra").put("target", "middle").put("output", "next");
        assertTrue(validator.validate(cycle.toString(), false).stream().anyMatch(i -> i.message().contains("Cycles")));
    }

    @Test
    void draftsRejectInvalidFieldsAndRecognizableSecrets() {
        ObjectNode graph = graph("Run Script");
        ObjectNode config = (ObjectNode) graph.path("nodes").get(1).path("config");
        config.put("scriptContent", "password=not-for-storage");
        config.put("timeout", "-2");
        assertTrue(validator.validate(graph.toString(), false).stream().anyMatch(i -> i.message().contains("secrets")));
        assertTrue(validator.validate(graph.toString(), false).stream().anyMatch(i -> "timeout".equals(i.field())));
        config.remove("scriptContent");
        config.put("unexpected", "value");
        assertTrue(validator.validate(graph.toString(), false).stream().anyMatch(i -> i.message().contains("Unknown")));
    }

    @Test
    void lifecycleCorrelationWindowIsBounded() {
        ObjectNode graph=graph("Process Lifecycle Analysis");
        ObjectNode config=(ObjectNode)graph.path("nodes").get(1).path("config");
        config.put("correlationWindowSeconds","86400");
        assertTrue(validator.validate(graph.toString(),true).isEmpty());
        config.put("correlationWindowSeconds","86401");
        assertTrue(validator.validate(graph.toString(),true).stream()
            .anyMatch(issue->"correlationWindowSeconds".equals(issue.field())));
    }
}
