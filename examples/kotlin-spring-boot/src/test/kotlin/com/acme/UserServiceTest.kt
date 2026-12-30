package com.acme

import io.kotest.matchers.shouldBe
import org.junit.jupiter.api.Test

class UserServiceTest {

    private val service = UserService()

    @Test
    fun `returns known user display name`() {
        service.displayName("u-1") shouldBe "Ada Lovelace"
    }

    @Test
    fun `falls back for unknown user id`() {
        service.displayName("u-999") shouldBe "Unknown"
    }
}
