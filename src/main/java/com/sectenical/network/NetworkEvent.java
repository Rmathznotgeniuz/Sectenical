package com.sectenical.network;

import com.sectenical.common.BaseEntity;
import com.sectenical.common.EventOrigin;
import com.sectenical.runtime.RuntimeEvent;
import jakarta.persistence.*;
import java.time.Instant;

@Entity @Table(name="network_events")
public class NetworkEvent extends BaseEntity {
    private String destinationAddress;
    private Integer destinationPort;
    private String protocol;
    private String direction;
    @ManyToOne @JoinColumn(name="runtime_event_id") private RuntimeEvent process;
    @Column(nullable=false) private Instant observedAt=Instant.now();
    @Enumerated(EnumType.STRING) @Column(nullable=false,length=32) private EventOrigin origin=EventOrigin.UNKNOWN;
    protected NetworkEvent(){}
    public NetworkEvent(String destinationAddress,Integer destinationPort,String protocol,String direction){
        this.destinationAddress=destinationAddress;this.destinationPort=destinationPort;this.protocol=protocol;this.direction=direction;
    }
    public void setProcess(RuntimeEvent process){this.process=process;}
    public String getDestinationAddress(){return destinationAddress;} public Integer getDestinationPort(){return destinationPort;}
    public String getProtocol(){return protocol;} public String getDirection(){return direction;} public RuntimeEvent getProcess(){return process;}
    public Instant getObservedAt(){return observedAt;}
    public EventOrigin getOrigin(){return origin;} public void setOrigin(EventOrigin origin){this.origin=java.util.Objects.requireNonNull(origin);}
}
