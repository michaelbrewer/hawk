package com.acme

import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Service

@Service
class UserService {

    private val activeUsers = mutableMapOf(
        "u-1" to "Ada Lovelace",
        "u-2" to "Grace Hopper",
    )

    fun displayName(userId: String): String {
        return activeUsers[userId] ?: "Unknown"
    }

    @Scheduled(fixedRate = 60_000)
    fun syncActiveUsers() {
        activeUsers.putIfAbsent("u-3", "Margaret Hamilton")
    }

    // Intentional dead function to exercise KEEN006.
    private fun deprecatedExport(ids: List<String>): String {
        return ids.joinToString(",") { displayName(it) }
    }
}
