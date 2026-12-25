package com.sectenical.workflow;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

@Component
public class WorkflowDefinitionValidator {
    public record Field(String key, String label, String kind, boolean required, List<String> options) {}
    public record Issue(String nodeId, String field, String message) {}
    private static Field text(String key, String label, boolean required) {
        return new Field(key, label, "text", required, List.of());
    }
    private static Field area(String key, String label, boolean required) {
        return new Field(key, label, "textarea", required, List.of());
    }
    private static Field number(String key, String label, boolean required) {
        return new Field(key, label, "number", required, List.of());
    }
    private static Field choice(String key, String label, boolean required, String... options) {
        return new Field(key, label, "select", required, List.of(options));
    }
    private static final Map<String, List<Field>> SCHEMAS = schemas();
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{1,80}");
    private static final Pattern ABSOLUTE_PATH = Pattern.compile("^(?:/|[A-Za-z]:[\\\\/]).+");
    private static final Pattern SECRET = Pattern.compile(
        "(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|authorization)['\"]?\\s*[:=]\\s*['\"]?[^\\s'\",;]+|-----BEGIN [A-Z ]*PRIVATE KEY-----|\\b(?:Bearer|Basic)\\s+[A-Za-z0-9+/=_-]{8,}|\\bhttps?://[^\\s/@]+@");
    private final ObjectMapper mapper;

    public WorkflowDefinitionValidator(ObjectMapper mapper) { this.mapper = mapper; }
    public Map<String, List<Field>> schemasByType() { return SCHEMAS; }

    private static Map<String, List<Field>> schemas() {
        Map<String, List<Field>> result = new LinkedHashMap<>();
        result.put("Start", List.of(choice("triggerType", "Trigger type", true, "Manual", "Scheduled", "Event-based"), area("triggerParameters", "Trigger parameters", false), area("inputVariables", "Input variables", false), text("executionContext", "Execution context", true)));
        result.put("Tetragon Event Trigger", List.of(choice("eventType", "Event type", true, "process_exec", "process_connect", "process_exit"), text("source", "Source identifier", false), text("host", "Host name", false)));
        result.put("Process Execution Analysis", List.of(choice("inspectInterpreter", "Inspect interpreter execution", true, "Yes", "No"), choice("inspectTemporaryPath", "Inspect temporary paths", true, "Yes", "No")));
        result.put("Process Ancestry Analysis", List.of(choice("source", "Ancestry source", true, "Embedded parent")));
        result.put("Process Lifecycle Analysis", List.of(number("correlationWindowSeconds", "Correlation window (seconds, maximum 86400)", true)));
        result.put("Network Connection Analysis", List.of(choice("source", "Connection source", true, "Recorded connection")));
        result.put("Privilege Analysis", List.of(choice("identity", "Baseline account identity", true, "Recorded UID")));
        result.put("Detection Rule Evaluation", List.of(choice("rule", "Built-in detection heuristic", true, "Runtime executable heuristic", "Network port heuristic")));
        result.put("End", List.of(choice("completionStatus", "Completion status", true, "Success", "Failure", "Cancelled"), area("outputVariables", "Output variables", false), area("completionMessage", "Completion message", false)));
        result.put("Execute Process", List.of(text("executablePath", "Executable path", true), area("arguments", "Command arguments", false), text("workingDirectory", "Working directory", false), number("timeout", "Execution timeout (seconds)", true), text("runAs", "Run-as identity", true), text("exitCodes", "Expected exit codes", true), area("environment", "Environment variables", false)));
        result.put("Run Script", List.of(choice("language", "Script language", true, "PowerShell", "Bash", "Python"), text("scriptPath", "Script path", false), area("scriptContent", "Script content", false), area("parameters", "Script parameters", false), text("workingDirectory", "Working directory", false), number("timeout", "Execution timeout (seconds)", true), area("environment", "Environment variables", false), text("exitCodes", "Expected exit codes", true)));
        result.put("Conditional Branch", List.of(text("conditionName", "Condition name", true), text("left", "Left-hand variable or expression", true), choice("operator", "Operator", true, "Equals", "Not Equals", "Greater Than", "Less Than", "Contains", "Exists"), text("value", "Comparison value", false)));
        result.put("File Operation", List.of(choice("operation", "Operation", true, "Read", "Create", "Copy", "Move", "Delete"), text("source", "Source path", false), text("destination", "Destination path", false), text("pattern", "File pattern", false), choice("integrity", "Integrity verification", true, "Required", "Not required"), area("permissions", "Permission requirements", true)));
        result.put("Network Operation", List.of(choice("operation", "Operation", true, "DNS Lookup", "TCP Connectivity Test", "HTTP Request"), text("destination", "Destination hostname or IP", true), number("port", "Port", false), choice("protocol", "Protocol", true, "DNS", "TCP", "HTTP", "HTTPS"), choice("method", "Request method", false, "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"), number("timeout", "Timeout (seconds)", true), text("expectedResponse", "Expected response", false), choice("policyValidation", "Network policy validation", true, "Required", "Not required")));
        result.put("Approval", List.of(text("approver", "Required approver or role", true), area("message", "Approval message", true), number("timeout", "Timeout (seconds)", true), area("escalation", "Escalation behaviour", true)));
        result.put("Security Check", List.of(choice("checkType", "Check type", true, "Privilege Baseline", "Process Validation", "File Integrity", "Network Policy", "Authentication"), text("host", "Target host", true), text("target", "Target account or process", true), area("baseline", "Expected security baseline", true), choice("severity", "Severity on failure", true, "LOW", "MEDIUM", "HIGH", "CRITICAL")));
        result.put("Notification", List.of(text("channel", "Channel", true), text("recipient", "Recipient", true), text("subject", "Subject", true), area("message", "Message template", true), choice("severity", "Severity", true, "LOW", "MEDIUM", "HIGH", "CRITICAL"), area("context", "Context variables to include", false)));
        return java.util.Collections.unmodifiableMap(result);
    }

    public List<Issue> validate(String json, boolean complete) {
        List<Issue> issues = new ArrayList<>();
        if (json == null || json.isBlank() || json.length() > 1_000_000) {
            issues.add(new Issue(null, null, "A workflow definition of at most 1 MB is required."));
            return issues;
        }
        JsonNode root;
        try { root = mapper.readTree(json); }
        catch (java.io.IOException ex) {
            issues.add(new Issue(null, null, "The workflow definition is not valid JSON."));
            return issues;
        }
        if (root == null || !root.isObject() || !root.path("nodes").isArray() || !root.path("connections").isArray()) {
            issues.add(new Issue(null, null, "The definition must contain node and connection arrays."));
            return issues;
        }
        root.fieldNames().forEachRemaining(key -> {
            if (!Set.of("nodes", "connections").contains(key)) issues.add(new Issue(null, null, "Unsupported definition field."));
        });
        if (root.path("nodes").size() > 200 || root.path("connections").size() > 400) {
            issues.add(new Issue(null, null, "The workflow exceeds the node or connection limit."));
            return issues;
        }
        Map<String, JsonNode> nodes = new LinkedHashMap<>();
        for (JsonNode node : root.path("nodes")) {
            String id = node.path("id").asText("");
            String type = node.path("type").asText("");
            if (!node.isObject() || !ID.matcher(id).matches() || nodes.putIfAbsent(id, node) != null) {
                issues.add(new Issue(null, null, "Node IDs must be unique and contain only letters, numbers, underscores or hyphens."));
                continue;
            }
            if (!SCHEMAS.containsKey(type)) {
                issues.add(new Issue(id, "type", "Unsupported node type."));
                continue;
            }
            node.fieldNames().forEachRemaining(key -> {
                if (!Set.of("id", "type", "label", "x", "y", "config").contains(key)) issues.add(new Issue(id, null, "Unsupported node field."));
            });
            if (!node.path("label").isMissingNode() && !node.path("label").isTextual()) issues.add(new Issue(id, "label", "Name must be text."));
            if (!node.path("x").isNumber() || !node.path("y").isNumber() ||
                !Double.isFinite(node.path("x").asDouble()) || !Double.isFinite(node.path("y").asDouble()) ||
                node.path("x").asDouble() < 0 || node.path("y").asDouble() < 0 ||
                node.path("x").asDouble() > 10000 || node.path("y").asDouble() > 10000) {
                issues.add(new Issue(id, null, "Node position must be within the canvas."));
            }
            if (complete && node.path("label").asText("").isBlank()) issues.add(new Issue(id, "label", "Name is required."));
            if (SECRET.matcher(node.path("label").asText("")).find()) issues.add(new Issue(id, "label", "Do not include secrets in node names."));
            JsonNode config = node.path("config");
            if (!config.isMissingNode() && !config.isObject()) {
                issues.add(new Issue(id, "config", "Configuration must be an object."));
                continue;
            }
            Set<String> allowed = new HashSet<>();
            for (Field field : SCHEMAS.get(type)) {
                allowed.add(field.key());
                JsonNode raw = config.path(field.key());
                if (!raw.isMissingNode() && !raw.isTextual()) {
                    issues.add(new Issue(id, field.key(), field.label() + " must be text."));
                    continue;
                }
                String value = raw.asText("").trim();
                if (complete && field.required() && value.isEmpty()) issues.add(new Issue(id, field.key(), field.label() + " is required."));
                if (!value.isEmpty() && field.kind().equals("select") && !field.options().contains(value)) issues.add(new Issue(id, field.key(), "Select a valid " + field.label().toLowerCase() + "."));
                if (!value.isEmpty() && field.kind().equals("number") && !value.matches("[1-9][0-9]{0,5}")) issues.add(new Issue(id, field.key(), field.label() + " must be a positive whole number."));
                if (field.key().equals("correlationWindowSeconds") && value.matches("[1-9][0-9]{0,5}") && Integer.parseInt(value) > 86400) issues.add(new Issue(id, field.key(), "Correlation window must not exceed 86400 seconds."));
                if (field.key().equals("port") && value.matches("[0-9]+") && (value.length() > 5 || Integer.parseInt(value) > 65535)) issues.add(new Issue(id, field.key(), "Port must be between 1 and 65535."));
                if (SECRET.matcher(value).find()) issues.add(new Issue(id, field.key(), "Do not store secrets in workflow configuration."));
                if (Set.of("executablePath", "scriptPath", "workingDirectory").contains(field.key()) && !value.isEmpty() && !ABSOLUTE_PATH.matcher(value).matches()) issues.add(new Issue(id, field.key(), field.label() + " must be an absolute path."));
                if (type.equals("File Operation") && Set.of("source", "destination").contains(field.key()) && !value.isEmpty() && !ABSOLUTE_PATH.matcher(value).matches()) issues.add(new Issue(id, field.key(), field.label() + " must be an absolute path."));
                if (type.equals("Network Operation") && field.key().equals("destination") && !value.isEmpty() && !value.matches("[A-Za-z0-9._:\\[\\]-]+")) issues.add(new Issue(id, field.key(), "Enter a hostname or IP address without a URL or command."));
                if (field.key().equals("exitCodes") && !value.isEmpty() && !value.matches("-?[0-9]+(?:\\s*,\\s*-?[0-9]+)*")) issues.add(new Issue(id, field.key(), "Enter comma-separated integer exit codes."));
            }
            if (config.isObject()) config.fieldNames().forEachRemaining(key -> {
                if (!allowed.contains(key)) issues.add(new Issue(id, key, "Unknown configuration field."));
            });
            if (complete) validateConditionalFields(id, type, config, issues);
        }
        validateConnections(root.path("connections"), nodes, issues, complete);
        return issues;
    }

    private static void validateConditionalFields(String id, String type, JsonNode config, List<Issue> issues) {
        if (type.equals("Start") && !config.path("triggerType").asText("").equals("Manual")) require(id, config, "triggerParameters", "Trigger parameters", issues);
        if (type.equals("Run Script") && config.path("scriptPath").asText("").isBlank() == config.path("scriptContent").asText("").isBlank()) issues.add(new Issue(id, "scriptPath", "Provide either a script path or script content."));
        if (type.equals("Conditional Branch") && !config.path("operator").asText("").equals("Exists")) require(id, config, "value", "Comparison value", issues);
        if (type.equals("File Operation")) {
            String operation = config.path("operation").asText("");
            if (Set.of("Read", "Copy", "Move", "Delete").contains(operation)) require(id, config, "source", "Source path", issues);
            if (Set.of("Create", "Copy", "Move").contains(operation)) require(id, config, "destination", "Destination path", issues);
        }
        if (type.equals("Network Operation")) {
            String operation = config.path("operation").asText("");
            String protocol = config.path("protocol").asText("");
            if (operation.equals("TCP Connectivity Test")) require(id, config, "port", "Port", issues);
            if (operation.equals("HTTP Request")) require(id, config, "method", "Request method", issues);
            if ((operation.equals("DNS Lookup") && !protocol.equals("DNS")) ||
                (operation.equals("TCP Connectivity Test") && !protocol.equals("TCP")) ||
                (operation.equals("HTTP Request") && !Set.of("HTTP", "HTTPS").contains(protocol))) {
                issues.add(new Issue(id, "protocol", "Select a protocol compatible with the operation."));
            }
        }
    }
    private static void require(String id, JsonNode config, String key, String label, List<Issue> issues) {
        if (config.path(key).asText("").isBlank()) issues.add(new Issue(id, key, label + " is required."));
    }
    private static List<String> outputs(String type) {
        return switch (type) {
            case "End" -> List.of();
            case "Conditional Branch" -> List.of("true", "false");
            case "Approval" -> List.of("approved", "rejected");
            case "Security Check" -> List.of("pass", "fail");
            default -> List.of("next");
        };
    }
    private static boolean isStart(String type) {
        return type.equals("Start") || type.equals("Tetragon Event Trigger");
    }
    private static void validateConnections(JsonNode connections, Map<String, JsonNode> nodes, List<Issue> issues, boolean complete) {
        Map<String, Set<String>> outgoing = new HashMap<>();
        Map<String, List<String>> edges = new HashMap<>();
        Map<String, Integer> incoming = new HashMap<>();
        for (JsonNode connection : connections) {
            String source = connection.path("source").asText(""), target = connection.path("target").asText("");
            String output = connection.path("output").asText("next");
            JsonNode from = nodes.get(source), to = nodes.get(target);
            if (!connection.isObject() || !connection.path("source").isTextual() || !connection.path("target").isTextual() ||
                (!connection.path("output").isMissingNode() && !connection.path("output").isTextual()) ||
                from == null || to == null || source.equals(target) ||
                isStart(to.path("type").asText("")) || !outputs(from.path("type").asText("")).contains(output)) {
                issues.add(new Issue(source.isBlank() ? null : source, null, "Invalid connection."));
                continue;
            }
            connection.fieldNames().forEachRemaining(key -> {
                if (!Set.of("source", "target", "output").contains(key)) issues.add(new Issue(source, null, "Unsupported connection field."));
            });
            if (!outgoing.computeIfAbsent(source, k -> new HashSet<>()).add(output)) {
                issues.add(new Issue(source, null, "Each output can have only one connection."));
                continue;
            }
            edges.computeIfAbsent(source, k -> new ArrayList<>()).add(target);
            incoming.merge(target, 1, Integer::sum);
        }
        Map<String, Integer> degrees = new HashMap<>();
        nodes.keySet().forEach(id -> degrees.put(id, incoming.getOrDefault(id, 0)));
        ArrayDeque<String> ready = new ArrayDeque<>();
        degrees.forEach((id, degree) -> { if (degree == 0) ready.add(id); });
        int visited = 0;
        while (!ready.isEmpty()) {
            String id = ready.remove(); visited++;
            for (String target : edges.getOrDefault(id, List.of())) if (degrees.merge(target, -1, Integer::sum) == 0) ready.add(target);
        }
        if (visited != nodes.size()) issues.add(new Issue(null, null, "Cycles are not supported."));
        if (!complete) return;
        List<String> starts = nodes.entrySet().stream().filter(e -> isStart(e.getValue().path("type").asText(""))).map(Map.Entry::getKey).toList();
        long ends = nodes.values().stream().filter(n -> n.path("type").asText("").equals("End")).count();
        if (starts.size() != 1) issues.add(new Issue(null, null, "Exactly one Start node is required."));
        if (ends == 0) issues.add(new Issue(null, null, "At least one End node is required."));
        for (var entry : nodes.entrySet()) {
            for (String output : outputs(entry.getValue().path("type").asText(""))) {
                if (!outgoing.getOrDefault(entry.getKey(), Set.of()).contains(output)) issues.add(new Issue(entry.getKey(), null, "Connect the " + output + " output."));
            }

        }
        if (starts.size() == 1) {
            Set<String> reachable = new HashSet<>();
            ArrayDeque<String> queue = new ArrayDeque<>();
            queue.add(starts.get(0));
            while (!queue.isEmpty()) {
                String id = queue.remove();
                if (reachable.add(id)) queue.addAll(edges.getOrDefault(id, List.of()));
            }
            nodes.keySet().stream().filter(id -> !reachable.contains(id)).forEach(id -> issues.add(new Issue(id, null, "Node is disconnected from Start.")));
        }

    }
}
