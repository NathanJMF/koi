package dev.koi.portal

import android.app.Application

class KoiPortalApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        PortalRuntime.init(this)
    }
}
