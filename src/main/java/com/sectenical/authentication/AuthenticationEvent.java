package com.sectenical.authentication;

import com.sectenical.common.BaseEntity;
import com.sectenical.common.EventOrigin;
import jakarta.persistence.*;
import java.time.Instant;

@Entity @Table(name="authentication_events")
public class AuthenticationEvent extends BaseEntity {
    @Column(nullable=false) private String account;
    @Column(nullable=false) private String sourceHost;
    @Column(nullable=false) private String outcome;
    @Column(nullable=false) private Instant observedAt=Instant.now();
    private boolean serviceAccount;
    @Enumerated(EnumType.STRING) @Column(nullable=false,length=32) private EventOrigin origin=EventOrigin.UNKNOWN;
    protected AuthenticationEvent(){}
    public AuthenticationEvent(String account,String sourceHost,String outcome,boolean serviceAccount){
        this.account=account;this.sourceHost=sourceHost;this.outcome=outcome;this.serviceAccount=serviceAccount;
    }
    public String getAccount(){return account;} public String getSourceHost(){return sourceHost;}
    public String getOutcome(){return outcome;} public Instant getObservedAt(){return observedAt;}
    public boolean isServiceAccount(){return serviceAccount;}
    public EventOrigin getOrigin(){return origin;} public void setOrigin(EventOrigin origin){this.origin=java.util.Objects.requireNonNull(origin);}
}
