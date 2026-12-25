package com.sectenical.network;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;

@Entity @Table(name="network_allowlist")
public class NetworkAllowlist extends BaseEntity {
    @Column(nullable=false) private String destination;
    private Integer destinationPort;
    @Column(nullable=false) private String protocol="tcp";
    @Column(nullable=false) private boolean enabled=true;
    protected NetworkAllowlist(){}
    public NetworkAllowlist(String destination,Integer destinationPort,String protocol){
        this.destination=destination;this.destinationPort=destinationPort;this.protocol=protocol;
    }
    public String getDestination(){return destination;} public Integer getDestinationPort(){return destinationPort;}
    public String getProtocol(){return protocol;} public boolean isEnabled(){return enabled;}
}
