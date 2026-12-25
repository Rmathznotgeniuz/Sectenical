package com.sectenical.response;

import com.sectenical.incident.SecurityIncident;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ResponseActionTest {
    @Test
    void requesterCannotApproveOwnRequest() {
        SecurityIncident incident=new SecurityIncident("Test","Test","HIGH",80);
        ResponseAction action=new ResponseAction(incident,"FLAG_ACCOUNT","admin","admin");
        assertThrows(IllegalArgumentException.class,()->action.approve("admin","Approved"));
    }

    @Test
    void approvedActionCannotBeChanged() {
        SecurityIncident incident=new SecurityIncident("Test","Test","HIGH",80);
        ResponseAction action=new ResponseAction(incident,"FLAG_ACCOUNT","account","analyst");
        action.approve("admin","Approved");
        assertThrows(IllegalStateException.class,()->action.reject("admin","Rejected"));
    }

    @Test
    void approvedActionRecordsApproverAndTime() {
        SecurityIncident incident=new SecurityIncident("Test","Test","HIGH",80);
        ResponseAction action=new ResponseAction(incident,"FLAG_ACCOUNT","account","analyst");
        action.approve("admin","Approved");
        assertEquals("APPROVED",action.getStatus());
        assertEquals("admin",action.getApprover());
        assertNotNull(action.getDecidedAt());
    }
}
