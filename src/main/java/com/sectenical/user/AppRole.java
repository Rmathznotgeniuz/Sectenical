package com.sectenical.user;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;

@Entity
@Table(name="app_roles")
public class AppRole extends BaseEntity {
    @Column(unique=true, nullable=false)
    private String name;
    protected AppRole(){}
    public AppRole(String name){this.name=name;}
    public String getName(){return name;}
}
