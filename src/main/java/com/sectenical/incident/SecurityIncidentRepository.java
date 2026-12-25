package com.sectenical.incident;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
public interface SecurityIncidentRepository extends JpaRepository<SecurityIncident,Long>{
    List<SecurityIncident> findTop20ByOrderByCreatedAtDesc();
    java.util.Optional<SecurityIncident> findFirstByCorrelationKeyAndStatusOrderByCreatedAtDesc(String correlationKey,String status);
}
