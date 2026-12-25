package com.sectenical.common;

import com.sectenical.authentication.*;
import com.sectenical.detection.*;
import com.sectenical.network.*;
import com.sectenical.runtime.*;
import com.sectenical.workflow.*;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class DataInitializer {
    @Bean
    CommandLineRunner seed(WorkflowRepository workflows,WorkflowExecutionRepository executions,
                           RuntimeEventRepository runtime,NetworkEventRepository network,
                           AuthenticationEventRepository auth,DetectionRuleRepository rules){
        return args -> {
            if(workflows.count()==0){
                Workflow payroll=workflows.save(new Workflow("Payroll Batch","finance-ops","a".repeat(64)));
                Workflow reports=workflows.save(new Workflow("Nightly Reports","data-ops","b".repeat(64)));
                WorkflowExecution first=new WorkflowExecution(payroll,"COMPLETED","scheduler");first.setOrigin(EventOrigin.SIMULATED);executions.save(first);
                WorkflowExecution second=new WorkflowExecution(reports,"RUNNING","scheduler");second.setOrigin(EventOrigin.SIMULATED);executions.save(second);
                RuntimeEvent re=new RuntimeEvent("exec-demo-001",4412L,4400L,"/usr/bin/bash","-c 'whoami'","service-batch","kali-node");re.setOrigin(EventOrigin.SIMULATED);runtime.save(re);
                re.associateWorkflow(payroll); runtime.save(re);
                NetworkEvent ne=new NetworkEvent("185.220.101.42",4444,"tcp","OUTBOUND");ne.setOrigin(EventOrigin.SIMULATED);ne.setProcess(re);network.save(ne);
                AuthenticationEvent firstAuth=new AuthenticationEvent("service-batch","10.10.1.10","SUCCESS",true);firstAuth.setOrigin(EventOrigin.SIMULATED);auth.save(firstAuth);
                AuthenticationEvent secondAuth=new AuthenticationEvent("admin","10.10.1.24","FAILED",false);secondAuth.setOrigin(EventOrigin.SIMULATED);auth.save(secondAuth);
                rules.save(new DetectionRule("SUSPICIOUS_OUTBOUND","Alert on reverse-shell and remote-admin ports",78));
                rules.save(new DetectionRule("UNUSUAL_PRIVILEGE","Alert on unexpected privileged execution",85));
            }
        };
    }
}
