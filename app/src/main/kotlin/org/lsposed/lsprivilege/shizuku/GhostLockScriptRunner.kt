package org.lsposed.lsprivilege.shizuku

import android.content.Context
import android.os.Process as AndroidProcess
import android.system.Os
import org.lsposed.lsprivilege.data.ManagerScanner
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit

/**
 * Executes the device-verified Honor 90 GhostLock chain exactly the way
 * honor90-ghostlock's launcher does it:
 *
 *  - stage the prebuilt exploit + the KernelSU v3.3.0 bundle in a fresh
 *    /data/local/tmp rundir,
 *  - render ksu_loader.tmpl with every placeholder (release/setup.sh leaves
 *    @INITSTOP@ unrendered, which makes the module reject an unknown param),
 *  - launch the exploit with KSU_RUNDIR; its kernel-SID anchor execs the
 *    loader itself once the cred/permissive writes land,
 *  - watch for the module, the loader DONE marker and the final enforce flip.
 *
 * This runs inside the Shizuku UserService (uid 2000, Seccomp=0), the same
 * domain the adb-shell script runs in. The bundled payload is the binary that
 * was verified end to end on REA-NX9 / 5.10.236 in the honor90-ghostlock repo;
 * nothing about the carrier route is re-implemented here.
 */
class GhostLockScriptRunner(
    private val context: Context,
    private val logSink: (String) -> Unit,
) {
    companion object {
        /** Exact uname -r of the device-verified Honor 90 target. */
        const val RELEASE = "5.10.236-android12-9-00006-g71f3aedc8b92-ab14427738"

        /* Link+slide symbols for this target (exploit/.../target.h). We pass
         * them explicitly because the prebuilt binary bakes LINK_BOOTID_CTL as
         * the *stringified macro* "(0xffffffc008000000ULL + 0x28a7da0ULL)".
         * strtoull() reads that as 0, so the emitted ksu_runtime.env would carry
         * BOOTID_CTL_RT = bare slide (0x2db8200000) and kernelsu's
         * restore_bootid() would blind-write a userspace-range address from
         * kernel mode on init_module -> oops/hang/lockup. ksu_load_ko.sh
         * resolves the same expression arithmetically and exports all three;
         * this is the exact env it passes to the exploit. */
        private const val LINK_COMMIT_CRED = "0xffffffc008186308"
        private const val LINK_BOOTID_CTL = "0xffffffc00a8a7da0" // KIMAGE_TEXT_BASE + 0x28a7da0
        private const val LINK_BOOTID_BUF = "0xffffffc00aa61bbd"

        private const val ASSET_DIR = "ghostlock"
        private const val SETSID = "/system/bin/setsid"
        private const val BASE_DIR = "/data/local/tmp/lsprivilege"
        private const val TEMPLATE_NAME = "ksu_loader.tmpl"
        private const val LOCK_NAME = "ghostlock_active_run"
        private const val MODE_0755 = 0x1ED
        private const val MODE_0644 = 0x1A4

        /* setup.sh watches 60 x 5s; a miss returns 2 and the device may
         * reboot on its own. Keep the same watch budget plus a small margin. */
        private const val TOTAL_TIMEOUT_MS = 6 * 60 * 1000L
        private const val POST_MODULE_TIMEOUT_MS = 5 * 60 * 1000L
        private const val ENFORCE_TIMEOUT_MS = 5 * 60 * 1000L

        private val PAYLOADS = listOf(
            "exploit",
            "kernelsu.ko",
            "ksud",
            "load_ko",
            "magiskpolicy",
            "kmsg_dumper",
            "ksu_rules",
        )
        private val EXECUTABLES = setOf("exploit", "ksud", "load_ko", "magiskpolicy", "kmsg_dumper")

        /* Command lines of every process the chain can leave behind. Our staged
         * exploit keeps its rundir path (which contains ksu_run_); the anchor,
         * loader runner and cmd watcher cloak themselves. */
        private val CHAIN_MARKERS = listOf(
            "gl_exploit",
            "ksu_loader.sh",
            "ksu_run_",
            "ksanch0r",
            "ksuldrn",
            "ksucmdwatch",
            "gl_parked",
        )


        private val ABORT_MARKERS = listOf(
            "permissive never landed",
            "SLIDE MISMATCH",
            "bind-mount failed",
            "policy check failed",
            "sig_enforce was not disabled",
        )

        /** True when this build carries the bundle and the device is the verified target. */
        fun supports(context: Context, release: String): Boolean {
            if (release != RELEASE) return false
            return runCatching {
                val names = context.assets.list(ASSET_DIR)?.toSet().orEmpty()
                PAYLOADS.all { it in names } && TEMPLATE_NAME in names
            }.getOrDefault(false)
        }
    }

    private fun log(message: String) = logSink(message)

    fun run(debugDir: String?, onStep: (String, String) -> Unit): Int {
        val preflight = preflight()
        if (preflight != 0) return preflight

        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.ROOT).format(Date())
        val rundir = File(BASE_DIR, "ksu_run_$stamp")
        if (!acquireLock(rundir)) return 1
        var launched = false
        val status: (String, String) -> Unit = { step, state ->
            runCatching { onStep(step, state) }
            Unit
        }

        log("<b> GhostLock script chain: ${rundir.absolutePath}")
        return try {
            stage(rundir)
            status("w1a", "in_progress")

            val exploit = File(rundir, "exploit")
            val glLog = File(rundir, "gl.log")
            /* ksu_load_ko.sh runs the exploit under setsid with stdin from
             * /dev/null. Do the same: the chain outlives the Shizuku
             * UserService (which exits as soon as this call returns), and a
             * stray SIGHUP/SIGKILL to the walk's parked threads panics the
             * kernel. */
            val command = if (File(SETSID).canExecute()) {
                listOf(SETSID, exploit.absolutePath)
            } else {
                listOf(exploit.absolutePath)
            }
            ProcessBuilder(command)
                .directory(rundir)
                .redirectErrorStream(true)
                .redirectOutput(glLog)
                .redirectInput(File("/dev/null"))
                .apply {
                    /* Mirror ksu_load_ko.sh's EXPLOIT_ENV: the walk knobs are
                     * baked into the static binary, but the loader handoff
                     * needs the runtime symbol links exported here (the baked
                     * LINK_BOOTID_CTL is unusable, see the companion). */
                    environment()["KSU_LOADER"] = "1"
                    environment()["KSU_RUNDIR"] = rundir.absolutePath
                    environment()["FLIP_SIG"] = "0"
                    environment()["LINK_COMMIT_CRED"] = LINK_COMMIT_CRED
                    environment()["LINK_BOOTID_CTL"] = LINK_BOOTID_CTL
                    environment()["LINK_BOOTID_BUF"] = LINK_BOOTID_BUF
                    environment()["PATH"] = "/system/bin:/system/xbin:/vendor/bin"
                    environment()["TMPDIR"] = rundir.absolutePath
                }
                .start()
            launched = true
            log("<b> exploit running (log: ${glLog.absolutePath})")

            val sink: (String) -> Unit = { line ->
                log(line)
                when {
                    line.contains("anchor rooted") || line.contains("pred_root_pipe") -> {
                        status("w1a", "completed")
                        status("w1b", "completed")
                        status("w2a", "in_progress")
                    }

                    line.contains("setenforce SUCCEEDED") || line.contains("permissive landed") -> {
                        status("w1a", "completed")
                        status("w1b", "completed")
                    }

                    line.contains("KernelSU module loaded") -> {
                        status("w2a", "completed")
                        status("w2b", "completed")
                        status("w3a", "in_progress")
                    }

                    line.contains("KSU_LOAD_DONE") -> {
                        status("w3a", "completed")
                        status("w3b", "completed")
                        status("w3c", "in_progress")
                    }

                    else -> Unit
                }
            }

            val tailer = Thread({ tail(rundir, sink) }, "ghostlock-tailer").apply {
                isDaemon = true
                start()
            }

            val outcome = watch(rundir, status)
            /* Let the tailer flush the last loader lines before it stops. */
            Thread.sleep(400)
            tailer.interrupt()
            runCatching { tailer.join(1000) }
            copyDebug(rundir, debugDir)
            if (outcome == 0) releaseLock(rundir)
            outcome
        } catch (error: Throwable) {
            if (!launched) runCatching { releaseLock(rundir) }
            log("<-> GhostLock error: ${error::class.java.simpleName}: ${error.message}")
            1
        }
    }

    private fun preflight(): Int {
        if (AndroidProcess.myUid() != AndroidProcess.SHELL_UID) {
            log("<-> error: GhostLock needs the Shizuku shell uid (got ${AndroidProcess.myUid()})")
            return 1
        }
        val status = readText(File("/proc/self/status"))
        if (!Regex("(?m)^Seccomp:\\s*0$").containsMatchIn(status)) {
            log("<-> error: Shizuku UserService is still seccomp-filtered")
            return 1
        }
        val release = System.getProperty("os.version", "").orEmpty()
        if (release != RELEASE) {
            log("<-> error: GhostLock bundle targets $RELEASE, device is $release")
            return 1
        }
        if (moduleLoaded()) {
            log("<-> a KernelSU module is already loaded; reboot the phone first")
            return 1
        }
        findChainProcess()?.let { pid ->
            log("<-> a previous GhostLock chain is still alive (pid $pid); reboot the phone first")
            return 1
        }
        stopManagers()
        return 0
    }

    /**
     * A crash or a dropped UserService can leave the exploit/loader alive with
     * the global boot_id hijacked. Two concurrent chains corrupt kernel memory,
     * so refuse a second run until the device reboots. The lock records the
     * boot stamp and is ignored automatically once the device has rebooted.
     */
    private fun acquireLock(rundir: File): Boolean {
        val lock = File(BASE_DIR, LOCK_NAME)
        val currentBoot = bootStamp()
        if (lock.isFile) {
            val lines = runCatching { lock.readLines() }.getOrDefault(emptyList())
            val lockedDir = lines.getOrNull(0).orEmpty()
            val lockedBoot = lines.getOrNull(1).orEmpty()
            if (lockedBoot.isNotEmpty() && currentBoot.isNotEmpty() && lockedBoot != currentBoot) {
                log("<s> clearing stale GhostLock lock from a previous boot")
                runCatching { lock.delete() }
            } else {
                log(
                    "<-> a GhostLock run is already marked active" +
                        (if (lockedDir.isNotEmpty()) " ($lockedDir)" else "") +
                        "; reboot the phone before retrying",
                )
                return false
            }
        }
        runCatching {
            File(BASE_DIR).mkdirs()
            lock.writeText("${rundir.absolutePath}\n$currentBoot\n")
        }.onFailure {
            log("<s> warning: cannot write ${lock.absolutePath}: ${it.message}")
        }
        return true
    }

    private fun releaseLock(rundir: File) {
        val lock = File(BASE_DIR, LOCK_NAME)
        if (!lock.isFile) return
        val lockedDir = runCatching { lock.readLines().firstOrNull().orEmpty() }.getOrDefault("")
        if (lockedDir == rundir.absolutePath) runCatching { lock.delete() }
    }

    /**
     * Boot identity from /proc/stat's btime, NOT /proc/sys/kernel/random/boot_id.
     * The exploit hijacks boot_id's ctl_table.data as its R/W channel, so after
     * the first walk every boot_id read returns arbitrary kernel memory — using
     * it would report a reboot that never happened (and would let a second
     * chain start against a live hijack, corrupting kernel state).
     */
    private fun bootStamp(): String = readText(File("/proc/stat"))
        .lineSequence()
        .firstOrNull { it.startsWith("btime ") }
        ?.removePrefix("btime ")
        ?.trim()
        .orEmpty()

    private fun stage(rundir: File) {
        if (!rundir.isDirectory && !rundir.mkdirs()) {
            error("cannot create ${rundir.absolutePath}")
        }
        for (name in PAYLOADS) {
            val target = File(rundir, name)
            context.assets.open("$ASSET_DIR/$name").use { input ->
                FileOutputStream(target).use { output -> input.copyTo(output, 64 * 1024) }
            }
            if (target.length() == 0L) error("staged $name is empty")
            Os.chmod(target.absolutePath, if (name in EXECUTABLES) MODE_0755 else MODE_0644)
            if (name in EXECUTABLES || name.endsWith(".ko")) {
                require(isElf(target)) { "staged $name is not an ELF file" }
            }
            log("<s> staged $name (${target.length()} bytes)")
        }

        val template = context.assets.open("$ASSET_DIR/$TEMPLATE_NAME")
            .bufferedReader(StandardCharsets.UTF_8)
            .use { it.readText() }
        val script = File(rundir, "ksu_loader.sh")
        script.writeText(render(template, rundir))
        Os.chmod(script.absolutePath, MODE_0755)
        log("<s> rendered ksu_loader.sh")
    }

    /**
     * Every placeholder must be substituted. Unlike release/setup.sh this also
     * renders @INITSTOP@: left literal, the loader would pass the unknown
     * `init_stop=@INITSTOP@` module parameter and init_module would reject the
     * .ko. `0` makes the `[ 0 != 0 ]` guard skip the parameter entirely.
     */
    private fun render(template: String, rundir: File): String {
        val stamp = rundir.name.removePrefix("ksu_run_")
        return template.replace("\r\n", "\n")
            .replace("@RUNDIR@", rundir.absolutePath)
            .replace("@STAMP@", stamp)
            .replace("@FREEZE_HISECD@", "1")
            .replace("@ALLOW_SHELL@", "0")
            .replace("@STAGES@", "1")
            .replace("@ENFORCE@", "1")
            .replace("@RESUME_HISECD@", "1")
            .replace("@KEEP_KMSG@", "0")
            .replace("@NOLOAD@", "0")
            .replace("@INITSTOP@", "0")
    }

    private fun watch(
        rundir: File,
        status: (String, String) -> Unit,
    ): Int {
        val glLog = File(rundir, "gl.log")
        val ksuLog = File(rundir, "ksu_load.log")
        val started = System.currentTimeMillis()
        val bootStamp = bootStamp()
        var moduleAt = 0L
        var loaderDone = false
        var aborted = false
        var rebooted = false

        while (true) {
            val now = System.currentTimeMillis()
            val ksu = readText(ksuLog)
            val gl = readText(glLog)
            if (ksu.contains("KSU_LOAD_DONE") || gl.contains("KSU_LOAD_DONE")) loaderDone = true
            if (ABORT_MARKERS.any { ksu.contains(it) || gl.contains(it) }) {
                aborted = true
                break
            }
            if (bootStamp.isNotEmpty() &&
                this@GhostLockScriptRunner.bootStamp().let { it.isNotEmpty() && it != bootStamp }
            ) {
                rebooted = true
                break
            }

            val module = moduleLoaded()
            if (module && moduleAt == 0L) {
                moduleAt = now
                log("<b> GhostLock: kernelsu appeared in /proc/modules")
                status("w2a", "completed")
                status("w2b", "completed")
                status("w3a", "in_progress")
            }

            /* Do not treat the parent exploit exiting as a dead chain: its
             * anchor and loader children are reparented and keep working, as
             * they do in release/setup.sh. A miss is decided by the timeout,
             * an abort marker or a reboot. */
            if (loaderDone) break
            if (module && now - moduleAt > POST_MODULE_TIMEOUT_MS) break
            if (now - started > TOTAL_TIMEOUT_MS) {
                log("<-> GhostLock: overall timeout")
                break
            }
            Thread.sleep(1000)
        }

        val module = moduleLoaded()
        if (rebooted) {
            log("<-> GhostLock: the device rebooted mid-run; run it again when it is back")
            return 1
        }
        if (aborted) {
            log("<-> GhostLock: the loader aborted (see ksu_load.log)")
            requestReboot(rundir)
            return 1
        }
        if (!module) {
            log("<-> GhostLock: kernelsu did not load (route miss or dead chain)")
            lastLines(glLog, 8).forEach { log("<-> gl: $it") }
            lastLines(ksuLog, 8).forEach { log("<-> ksu: $it") }
            requestReboot(rundir)
            return 1
        }

        if (!loaderDone) {
            log("<-> GhostLock: loader DONE marker not seen; waiting for SELinux")
        }
        if (!waitEnforcing()) {
            log("<-> GhostLock: module is live but SELinux is still permissive; reboot before use")
            return 1
        }

        status("w3a", "completed")
        status("w3b", "completed")
        status("w3c", "completed")
        log("<b> GhostLock: root is live and SELinux is enforcing")
        launchManager()
        return 0
    }

    private fun waitEnforcing(): Boolean {
        val deadline = System.currentTimeMillis() + ENFORCE_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            if (selinuxEnforcing()) return true
            Thread.sleep(1000)
        }
        return selinuxEnforcing()
    }

    private fun tail(rundir: File, sink: (String) -> Unit) {
        val files = listOf("gl.log", "ksu_load.log")
        val offsets = files.associateWith { 0L }.toMutableMap()
        val pending = files.associateWith { StringBuilder() }.toMutableMap()
        while (!Thread.currentThread().isInterrupted) {
            for (name in files) {
                drain(File(rundir, name), name, offsets, pending, sink)
            }
            try {
                Thread.sleep(150)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
    }

    private fun drain(
        file: File,
        name: String,
        offsets: MutableMap<String, Long>,
        pending: MutableMap<String, StringBuilder>,
        sink: (String) -> Unit,
    ) {
        if (!file.isFile) return
        runCatching {
            RandomAccessFile(file, "r").use { raf ->
                var offset = offsets[name] ?: 0L
                if (offset > raf.length()) {
                    offset = 0L
                    pending[name]?.setLength(0)
                }
                raf.seek(offset)
                val line = pending.getOrPut(name) { StringBuilder() }
                while (true) {
                    val byte = raf.read()
                    if (byte == -1) break
                    if (byte == '\n'.code) {
                        if (line.isNotEmpty()) {
                            sink(line.toString())
                            line.setLength(0)
                        }
                    } else if (byte != '\r'.code) {
                        line.append(byte.toChar())
                    }
                }
                offsets[name] = raf.filePointer
            }
        }
    }

    private fun requestReboot(rundir: File) {
        val request = File(rundir, "cmd_req")
        if (request.isFile) {
            val written = runCatching {
                FileOutputStream(request, true).use { it.write("reboot".toByteArray()) }
                true
            }.getOrDefault(false)
            if (written) {
                log("<s> asked the kernel-domain cmd watcher to reboot")
                return
            }
        }
        log("<-> reboot the phone manually: the Chain's boot_id pointer may still be hijacked")
    }

    private fun copyDebug(rundir: File, debugDir: String?) {
        if (debugDir.isNullOrBlank()) return
        runCatching {
            val dest = File(debugDir)
            if (!dest.isDirectory && !dest.mkdirs()) return@runCatching
            for (name in listOf("gl.log", "ksu_load.log", "kmsg_cap.txt", "loadko_result.log", "ksu_runtime.env")) {
                val source = File(rundir, name)
                if (source.isFile) {
                    source.copyTo(File(dest, "ghostlock-$name"), overwrite = true)
                }
            }
            log("<s> GhostLock debug logs copied to ${dest.absolutePath}")
        }.onFailure {
            log("<s> could not copy GhostLock debug logs: ${it.message}")
        }
    }

    private fun launchManager() {
        val packages = (
            listOf("me.weishu.kernelsu") +
                ManagerScanner.resolvePackages(null) +
                "com.rifsxd.ksunext"
            ).distinct()
        val installed = packages.firstOrNull { pkg ->
            runCatching { context.packageManager.getPackageInfo(pkg, 0) }.isSuccess
        }
        if (installed == null) {
            log("<-> no KernelSU manager installed; install KernelSU v3.3.0 to manage root")
            return
        }

        /* Resolve through cmd so the launch does not depend on the shell
         * process's package-visibility view. */
        val activity = runCatching {
            val proc = ProcessBuilder(
                "/system/bin/cmd", "package", "resolve-activity", "--brief",
                "-c", "android.intent.category.LAUNCHER", installed,
            ).redirectErrorStream(true).start()
            proc.waitFor(5, TimeUnit.SECONDS)
            proc.inputStream.bufferedReader().readText()
                .lineSequence()
                .map { it.trim() }
                .lastOrNull { it.contains('/') }
        }.getOrNull()

        val started = if (activity != null) {
            runCatching {
                ProcessBuilder("/system/bin/am", "start", "-n", activity).start()
                    .waitFor(5, TimeUnit.SECONDS)
            }.getOrDefault(false)
        } else {
            runCatching {
                ProcessBuilder("/system/bin/monkey", "-p", installed, "-c",
                    "android.intent.category.LAUNCHER", "1").start()
                    .waitFor(5, TimeUnit.SECONDS)
            }.getOrDefault(false)
        }
        log(
            if (started) "<b> launched manager: $installed"
            else "<-> could not launch manager $installed",
        )
    }

    private fun stopManagers() {
        val packages = (
            ManagerScanner.resolvePackages(null) +
                "com.rifsxd.ksunext"
            ).distinct()
        for (pkg in packages) {
            val isInstalled = runCatching {
                context.packageManager.getPackageInfo(pkg, 0)
            }.isSuccess
            if (!isInstalled) continue
            runCatching {
                ProcessBuilder("/system/bin/am", "force-stop", pkg)
                    .redirectErrorStream(true)
                    .start()
                    .waitFor(5, TimeUnit.SECONDS)
                log("<s> stopped manager: $pkg")
            }
        }
    }

    private fun findChainProcess(): Int? {
        val self = AndroidProcess.myPid()
        for (entry in File("/proc").list().orEmpty()) {
            val pid = entry.toIntOrNull() ?: continue
            if (pid == self) continue
            val cmdline = runCatching {
                File("/proc/$pid/cmdline").readBytes()
                    .toString(StandardCharsets.UTF_8)
                    .replace('\u0000', ' ')
                    .trim()
            }.getOrNull().orEmpty()
            if (cmdline.isEmpty()) continue
            if (CHAIN_MARKERS.any { cmdline.contains(it) }) return pid
        }
        return null
    }

    private fun moduleLoaded(): Boolean = readText(File("/proc/modules"))
        .lineSequence()
        .any { it.substringBefore(' ').equals("kernelsu", ignoreCase = true) }

    private fun selinuxEnforcing(): Boolean =
        readText(File("/sys/fs/selinux/enforce")).trim() == "1"

    private fun isElf(file: File): Boolean = runCatching {
        file.inputStream().use { input ->
            val magic = ByteArray(4)
            input.read(magic) == 4 &&
                magic[0] == 0x7F.toByte() &&
                magic[1] == 'E'.code.toByte() &&
                magic[2] == 'L'.code.toByte() &&
                magic[3] == 'F'.code.toByte()
        }
    }.getOrDefault(false)

    private fun readText(file: File): String =
        runCatching { if (file.isFile) file.readText() else "" }.getOrDefault("")

    private fun lastLines(file: File, count: Int): List<String> =
        readText(file).lineSequence().filter { it.isNotBlank() }.toList().takeLast(count)
}
