package com.sectenical.common;

import com.sectenical.authentication.AuthenticationEventRepository;
import com.sectenical.detection.DetectionRuleRepository;
import com.sectenical.network.NetworkEventRepository;
import com.sectenical.runtime.RuntimeEventRepository;
import com.sectenical.workflow.WorkflowRepository;
import com.sectenical.workflow.WorkflowExecutionRepository;
import org.junit.jupiter.api.Test;

import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.*;

class DataInitializerTest {
    @Test
    void seedRecordsAreMarkedSimulated() throws Exception {
        WorkflowRepository workflows=mock(WorkflowRepository.class);
        WorkflowExecutionRepository executions=mock(WorkflowExecutionRepository.class);
        RuntimeEventRepository runtime=mock(RuntimeEventRepository.class);
        NetworkEventRepository network=mock(NetworkEventRepository.class);
        AuthenticationEventRepository authentication=mock(AuthenticationEventRepository.class);
        when(workflows.save(any())).thenAnswer(call->call.getArgument(0));
        new DataInitializer().seed(workflows,executions,runtime,network,authentication,mock(DetectionRuleRepository.class)).run();
        verify(executions,times(2)).save(argThat(e->e.getOrigin()==EventOrigin.SIMULATED));
        verify(runtime,times(2)).save(argThat(e->e.getOrigin()==EventOrigin.SIMULATED));
        verify(network).save(argThat(e->e.getOrigin()==EventOrigin.SIMULATED));
        verify(authentication,times(2)).save(argThat(e->e.getOrigin()==EventOrigin.SIMULATED));
    }
}
