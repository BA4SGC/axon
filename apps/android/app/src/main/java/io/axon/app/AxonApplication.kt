package io.axon.app

import android.app.Application
import io.axon.app.state.AxonRepository

class AxonApplication : Application() {
    lateinit var repository: AxonRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = AxonRepository(applicationContext)
    }
}
