package com.sectenical.workflow;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.anonymous;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class WorkflowPagesTest {
    @DynamicPropertySource
    static void workflowKey(DynamicPropertyRegistry registry) {
        byte[] key = new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        String encoded = java.util.Base64.getEncoder().encodeToString(key);
        registry.add("SECTENICAL_WORKFLOW_ENCRYPTION_KEY", () -> encoded);
    }
    private static final String DEFINITION = """
        {"nodes":[{"id":"s","type":"Start","label":"Beginning","x":10,"y":20,"config":{"triggerType":"Manual","executionContext":"operator"}},{"id":"e","type":"End","label":"Done","x":300,"y":20,"config":{"completionStatus":"Success"}}],"connections":[{"source":"s","target":"e","output":"next"}]}
        """.trim();
    @Autowired MockMvc mvc;
    @Autowired WorkflowRepository workflows;
    @Autowired WorkflowExecutionRepository executions;
    @Autowired WorkflowIntegrityService integrity;

    @Test
    @Transactional
    void registryAndExecutionsHaveSeparatePages() throws Exception {
        Workflow workflow = workflows.save(new Workflow("Page Test Workflow", "test-owner", "a".repeat(64)));
        executions.saveAndFlush(new WorkflowExecution(workflow, "TEST_STATUS", "test-initiator"));

        mvc.perform(get("/workflows").with(user("analyst").roles("SECURITY_ANALYST")))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("<h1 class=\"page-title\">Workflow Registry</h1>")))
            .andExpect(content().string(containsString("Page Test Workflow")))
            .andExpect(content().string(not(containsString("test-initiator"))))
            .andExpect(content().string(containsString("href=\"/workflows/executions\"")));

        mvc.perform(get("/workflows/executions").with(user("analyst").roles("SECURITY_ANALYST")))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("<h1 class=\"page-title\">Workflow Executions</h1>")))
            .andExpect(content().string(containsString("Page Test Workflow")))
            .andExpect(content().string(containsString("TEST_STATUS")))
            .andExpect(content().string(containsString("test-initiator")));
    }

    @Test
    void executionPageRequiresAuthentication() throws Exception {
        mvc.perform(get("/workflows/executions").with(anonymous())).andExpect(status().is3xxRedirection());
    }

    @Test
    void newWorkflowDetailsAppearAboveDesigner() throws Exception {
        String html = mvc.perform(get("/workflows/designer").with(user("admin").roles("ADMIN")))
            .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        int canvas = html.indexOf("class=\"designer-layout\"");
        for (String placeholder : new String[]{"Workflow name", "Owner", "Description"}) {
            int field = html.indexOf("placeholder=\"" + placeholder + "\"");
            org.junit.jupiter.api.Assertions.assertTrue(field >= 0 && field < canvas, placeholder);
        }
    }

    @Test
    @Transactional
    void designerPersistsGraphAndKeepsSaveAndApprovalAdminOnly() throws Exception {
        mvc.perform(post("/workflows/designer/save").with(user("analyst").roles("SECURITY_ANALYST")).with(csrf())
            .param("name", "Designer Persistence").param("owner", "owner").param("definitionJson", DEFINITION))
            .andExpect(status().isForbidden());
        mvc.perform(post("/workflows/designer/save").with(user("admin").roles("ADMIN"))
            .param("name", "Designer Persistence").param("owner", "owner").param("definitionJson", DEFINITION))
            .andExpect(status().isForbidden());
        mvc.perform(post("/workflows/designer/save").with(user("admin").roles("ADMIN")).with(csrf())
            .param("name", "Designer Persistence").param("owner", "owner").param("definitionJson", DEFINITION))
            .andExpect(status().is3xxRedirection());
        Workflow saved = workflows.findByName("Designer Persistence").orElseThrow();
        org.junit.jupiter.api.Assertions.assertEquals(DEFINITION, integrity.designerDefinition(saved));
        org.junit.jupiter.api.Assertions.assertTrue(saved.getDefinitionJson().startsWith("ENCv1:"));
        org.junit.jupiter.api.Assertions.assertFalse(saved.getDefinitionJson().contains("executionContext"));
        org.junit.jupiter.api.Assertions.assertFalse(saved.isApproved());
        mvc.perform(get("/workflows/" + saved.getId() + "/designer").with(user("analyst").roles("SECURITY_ANALYST")))
            .andExpect(status().isOk()).andExpect(content().string(containsString("Beginning")))
            .andExpect(content().string(containsString("executionContext")))
            .andExpect(content().string(not(containsString("id=\"saveWorkflow\""))));
        mvc.perform(get("/workflows/" + saved.getId() + "/designer").with(user("admin").roles("ADMIN")))
            .andExpect(status().isOk()).andExpect(content().string(containsString("id=\"saveWorkflow\"")));
        mvc.perform(post("/workflows/" + saved.getId() + "/approve").with(user("analyst").roles("SECURITY_ANALYST")).with(csrf()))
            .andExpect(status().isForbidden());
        mvc.perform(post("/workflows/" + saved.getId() + "/approve").with(user("admin").roles("ADMIN")).with(csrf()))
            .andExpect(status().is3xxRedirection());
        org.junit.jupiter.api.Assertions.assertTrue(workflows.findById(saved.getId()).orElseThrow().isApproved());
        String updated = DEFINITION.replace("Beginning", "Renamed start");
        mvc.perform(post("/workflows/" + saved.getId() + "/definition").with(user("admin").roles("ADMIN")).with(csrf())
            .param("name", "Designer Persistence").param("owner", "owner").param("definitionJson", updated))
            .andExpect(status().is3xxRedirection());
        Workflow modified = workflows.findById(saved.getId()).orElseThrow();
        org.junit.jupiter.api.Assertions.assertEquals(updated, integrity.designerDefinition(modified));
        org.junit.jupiter.api.Assertions.assertFalse(modified.isApproved());
        mvc.perform(get("/workflows/" + saved.getId() + "/designer").with(user("analyst").roles("SECURITY_ANALYST")))
            .andExpect(status().isOk()).andExpect(content().string(containsString("Renamed start")))
            .andExpect(content().string(containsString("connections")));
    }

    @Test
    @Transactional
    void invalidDraftCannotBeApprovedAndKnownSecretsCannotBeSaved() throws Exception {
        String incomplete = "{\"nodes\":[],\"connections\":[]}";
        mvc.perform(post("/workflows/designer/save").with(user("admin").roles("ADMIN")).with(csrf())
            .param("name", "Incomplete Designer").param("owner", "owner").param("definitionJson", incomplete))
            .andExpect(status().is3xxRedirection());
        Workflow saved = workflows.findByName("Incomplete Designer").orElseThrow();
        mvc.perform(post("/workflows/" + saved.getId() + "/approve").with(user("admin").roles("ADMIN")).with(csrf()))
            .andExpect(status().is3xxRedirection())
            .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash().attributeExists("workflowError"));
        org.junit.jupiter.api.Assertions.assertFalse(workflows.findById(saved.getId()).orElseThrow().isApproved());

        String secret = DEFINITION.replace("operator", "password=not-for-storage");
        mvc.perform(post("/workflows/designer/save").with(user("admin").roles("ADMIN")).with(csrf())
            .param("name", "Secret Designer").param("owner", "owner").param("definitionJson", secret))
            .andExpect(status().isBadRequest());
        org.junit.jupiter.api.Assertions.assertTrue(workflows.findByName("Secret Designer").isEmpty());
    }
}
