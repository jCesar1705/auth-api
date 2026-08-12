package mx.cinvestav.authapi.repository;

import mx.cinvestav.authapi.entity.OtpCode;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface OtpCodeRepository extends JpaRepository<OtpCode, Long> {

    Optional<OtpCode> findFirstByUserIdAndPurposeAndUsedFalseOrderByCreatedAtDesc(Long userId, String purpose);

    List<OtpCode> findByUserIdAndPurposeAndUsedFalse(Long userId, String purpose);

    Optional<OtpCode> findFirstByUserIdAndPurposeOrderByCreatedAtDesc(Long userId, String purpose);
}
