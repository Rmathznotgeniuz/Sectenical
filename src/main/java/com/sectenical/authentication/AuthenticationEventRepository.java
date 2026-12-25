package com.sectenical.authentication;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
public interface AuthenticationEventRepository extends JpaRepository<AuthenticationEvent,Long>{
    List<AuthenticationEvent> findByAccountOrderByObservedAtDesc(String account);
}
