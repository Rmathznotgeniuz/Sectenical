package com.sectenical.dashboard;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;

class DashboardProvenanceMigrationTest {
    @Test
    void migrationKeepsExistingRowsUnclassified() throws Exception {
        String url="jdbc:h2:mem:dashboard_"+UUID.randomUUID().toString().replace("-","")+";MODE=PostgreSQL;DB_CLOSE_DELAY=-1";
        Flyway.configure().dataSource(url,"sa","").locations("classpath:db/migration").target("6").load().migrate();
        try(var connection=DriverManager.getConnection(url,"sa","");var sql=connection.createStatement()){
            sql.executeUpdate("insert into workflows(created_at,name,owner,active,approved) values(current_timestamp,'legacy-flow','owner',true,false)");
            sql.executeUpdate("insert into workflow_executions(created_at,workflow_id,status,started_at) select current_timestamp,id,'RUNNING',current_timestamp from workflows where name='legacy-flow'");
            sql.executeUpdate("insert into runtime_events(created_at,exec_id,observed_at) values(current_timestamp,'legacy-exec',current_timestamp)");
            sql.executeUpdate("insert into network_events(created_at,destination_address,observed_at) values(current_timestamp,'192.0.2.3',current_timestamp)");
            sql.executeUpdate("insert into authentication_events(created_at,account,source_host,outcome,observed_at,service_account) values(current_timestamp,'legacy-account','host','FAILED',current_timestamp,false)");
        }
        Flyway.configure().dataSource(url,"sa","").locations("classpath:db/migration").target("7").load().migrate();
        try(var connection=DriverManager.getConnection(url,"sa","");var sql=connection.createStatement()){
            for(String table:new String[]{"workflow_executions","runtime_events","network_events","authentication_events"}){
                try(var rows=sql.executeQuery("select count(*) from "+table+" where origin='UNKNOWN'")){
                    rows.next();assertEquals(1,rows.getLong(1),table);
                }
            }
        }
    }
}
