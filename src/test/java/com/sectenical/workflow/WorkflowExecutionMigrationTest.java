package com.sectenical.workflow;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class WorkflowExecutionMigrationTest {
    @Test
    void preservesExistingExecutions() throws Exception {
        String url="jdbc:h2:mem:workflow_"+UUID.randomUUID().toString().replace("-","")+";MODE=PostgreSQL;DB_CLOSE_DELAY=-1";
        Flyway.configure().dataSource(url,"sa","").locations("classpath:db/migration").target("7").load().migrate();
        try(var connection=DriverManager.getConnection(url,"sa","");var sql=connection.createStatement()){
            sql.executeUpdate("insert into workflows(created_at,name,owner,active,approved) values(current_timestamp,'legacy','owner',true,false)");
            sql.executeUpdate("insert into workflow_executions(created_at,workflow_id,status,started_at,origin) select current_timestamp,id,'OLD',current_timestamp,'UNKNOWN' from workflows where name='legacy'");
        }
        Flyway.configure().dataSource(url,"sa","").locations("classpath:db/migration").target("8").load().migrate();
        try(var connection=DriverManager.getConnection(url,"sa","");var sql=connection.createStatement();
            var rows=sql.executeQuery("select status,origin,trigger_event_id,definition_hash,completed_at from workflow_executions")){
            assertTrue(rows.next());
            assertEquals("OLD",rows.getString("status"));
            assertEquals("UNKNOWN",rows.getString("origin"));
            assertNull(rows.getObject("trigger_event_id"));
            assertNull(rows.getString("definition_hash"));
            assertNull(rows.getObject("completed_at"));
            assertFalse(rows.next());
        }
    }

    @Test
    void controlMigrationPreservesLegacyHistoryAndAllowsRunningNodes() throws Exception {
        String url="jdbc:h2:mem:workflow_v9_"+UUID.randomUUID().toString().replace("-","")+";MODE=PostgreSQL;DB_CLOSE_DELAY=-1";
        Flyway.configure().dataSource(url,"sa","").locations("classpath:db/migration").target("8").load().migrate();
        try(var connection=DriverManager.getConnection(url,"sa","");var sql=connection.createStatement()){
            sql.executeUpdate("insert into workflows(created_at,name,owner,active,approved) values(current_timestamp,'legacy','owner',true,false)");
            sql.executeUpdate("insert into workflow_executions(created_at,workflow_id,status,started_at,origin) select current_timestamp,id,'OLD',current_timestamp,'UNKNOWN' from workflows");
            sql.executeUpdate("insert into workflow_node_executions(created_at,workflow_execution_id,node_id,node_type,status,started_at,completed_at) select current_timestamp,id,'old','End','SUCCEEDED',current_timestamp,current_timestamp from workflow_executions");
        }
        Flyway.configure().dataSource(url,"sa","").locations("classpath:db/migration").target("9").load().migrate();
        try(var connection=DriverManager.getConnection(url,"sa","");var sql=connection.createStatement()){
            try(var rows=sql.executeQuery("select status,partial,deadline_at from workflow_executions")){
                assertTrue(rows.next());assertEquals("OLD",rows.getString("status"));assertFalse(rows.getBoolean("partial"));
                assertNull(rows.getObject("deadline_at"));assertFalse(rows.next());
            }
            sql.executeUpdate("insert into workflow_node_executions(created_at,workflow_execution_id,node_id,node_type,status,started_at) select current_timestamp,id,'new','End','RUNNING',current_timestamp from workflow_executions");
            try(var rows=sql.executeQuery("select count(*) from workflow_node_executions")){
                assertTrue(rows.next());assertEquals(2,rows.getLong(1));
            }
        }
    }
}
