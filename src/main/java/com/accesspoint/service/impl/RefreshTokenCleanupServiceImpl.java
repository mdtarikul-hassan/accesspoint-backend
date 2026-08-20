package com.accesspoint.service.impl;

import com.accesspoint.repo.RefreshTokenRepo;
import com.accesspoint.service.RefreshTokenCleanupService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
@Slf4j
@RequiredArgsConstructor
public class RefreshTokenCleanupServiceImpl implements RefreshTokenCleanupService {

    private final RefreshTokenRepo refreshTokenRepo;

    @Value("${security.refresh-token-cleanup.enabled:true}")
    private boolean enabled;

    @Value("${security.refresh-token-cleanup.retention-days:30}")
    private int retentionDays;

    @Scheduled(cron = "0 0 3 * * *")
    @Transactional
    @Override
    public void purgeStaleTokens() {
        if(!enabled) {
            return;
        }
        Instant now = Instant.now();
        Instant cutoff = now.minus(retentionDays, ChronoUnit.DAYS);
        int deleted = refreshTokenRepo.deleteStaleTokens(now, cutoff);
        if(deleted > 0) {
            log.info("Refresh token cleanup: purged {} stale rows older than {} days", deleted, retentionDays);
        }
    }
}
