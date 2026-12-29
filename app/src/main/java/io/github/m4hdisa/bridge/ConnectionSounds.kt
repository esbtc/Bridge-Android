package io.github.m4hdisa.bridge

import android.app.NotificationManager
import android.content.Context
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.SoundPool
import android.util.Log

/**
 * A short soft sound when the connection comes up, and another when it goes down (the user's Disconnect, or a
 * drop). The sounds are Bulldozer's own (res/raw, made by tools/sounds/make_sounds.py). They play as
 * notification sounds: at the phone's notification volume, and not at all with the ringer on silent or
 * vibrate, or with Do Not Disturb on. Settings > Connection sounds turns them off.
 *
 * It follows VpnState in the app's process, which is the VPN service's too, so it works with the screens closed.
 */
object ConnectionSounds {
    private var pool: SoundPool? = null
    private var up = 0
    private var down = 0
    private var last = VpnState.Status.Stopped
    private lateinit var app: Context

    fun start(context: Context) {
        if (::app.isInitialized) return
        app = context.applicationContext
        last = VpnState.status
        VpnState.addListener { onState() }
    }

    private fun onState() {
        val now = VpnState.status
        val was = last
        last = now
        if (now == was) return
        when {
            now == VpnState.Status.Running -> play(true)
            was == VpnState.Status.Running -> play(false)
        }
    }

    private fun play(connected: Boolean) {
        runCatching {
            if (!Store(app).sounds || !allowed()) return
            val p = pool ?: load()
            val id = if (connected) up else down
            // The first time the sound may still be loading: it plays once it is ready.
            if (p.play(id, VOLUME, VOLUME, 1, 0, 1f) == 0) pending = id
        }.onFailure { Log.w("Bridge", "sound", it) }
    }

    @Volatile
    private var pending = 0

    private fun load(): SoundPool {
        val attributes = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_NOTIFICATION)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()
        val p = SoundPool.Builder().setMaxStreams(1).setAudioAttributes(attributes).build()
        p.setOnLoadCompleteListener { sp, id, status ->
            if (status == 0 && id == pending) {
                pending = 0
                sp.play(id, VOLUME, VOLUME, 1, 0, 1f)
            }
        }
        up = p.load(app, R.raw.sound_connect, 1)
        down = p.load(app, R.raw.sound_disconnect, 1)
        pool = p
        return p
    }

    /** Silent or vibrate, or Do Not Disturb: no sound. */
    private fun allowed(): Boolean {
        val audio = app.getSystemService(AudioManager::class.java) ?: return false
        if (audio.ringerMode != AudioManager.RINGER_MODE_NORMAL) return false
        val notes = app.getSystemService(NotificationManager::class.java)
        val filter = runCatching { notes?.currentInterruptionFilter }.getOrNull()
        return filter == null || filter == NotificationManager.INTERRUPTION_FILTER_ALL || filter == NotificationManager.INTERRUPTION_FILTER_UNKNOWN
    }

    /** The files are already quiet; this keeps them a touch under full notification volume. */
    private const val VOLUME = 0.8f
}
