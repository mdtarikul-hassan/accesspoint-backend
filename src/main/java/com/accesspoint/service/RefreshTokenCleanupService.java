package com.accesspoint.service;

public interface RefreshTokenCleanupService {

    void purgeStaleTokens();
}
