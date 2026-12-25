package com.sectenical.user;

import com.sectenical.common.BaseEntity;
import jakarta.persistence.*;
import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name="app_users")
public class AppUser extends BaseEntity {
    @Column(unique=true, nullable=false)
    private String username;
    @Column(nullable=false)
    private String passwordHash;
    @Column(nullable=false)
    private boolean enabled=true;
    @ManyToMany(fetch=FetchType.EAGER)
    @JoinTable(name="app_user_roles",
        joinColumns=@JoinColumn(name="user_id"),
        inverseJoinColumns=@JoinColumn(name="role_id"))
    private Set<AppRole> roles=new HashSet<>();
    protected AppUser(){}
    public AppUser(String username,String passwordHash){
        this.username=username;this.passwordHash=passwordHash;
    }
    public String getUsername(){return username;}
    public String getPasswordHash(){return passwordHash;}
    public boolean isEnabled(){return enabled;}
    public Set<AppRole> getRoles(){return roles;}
    public void setPasswordHash(String passwordHash){this.passwordHash=passwordHash;}
    public void setEnabled(boolean enabled){this.enabled=enabled;}
    public void addRole(AppRole role){roles.add(role);}
    public void removeRole(AppRole role){roles.remove(role);}
    public void setRoles(java.util.Set<AppRole> roles){this.roles=roles;}
}
