// Included inside RR::Patches after NativeCalls and the runtime helpers.
namespace SpawnerPreviews {
    namespace M = RR::Methods::SpawnerPreviews;
    namespace O = RR::Offsets::SpawnerPreviews;
    template <class T> static T& At(void* p, size_t offset) {
        return *reinterpret_cast<T*>(reinterpret_cast<uintptr_t>(p) + offset);
    }
    static SpawnerPreviewSchedule::State schedule;
    static void (*loadOriginal)(void*, void*) = nullptr;
    static void (*previewOriginal)(void*, void*) = nullptr;
    static void (*updateOriginal)(void*, void*) = nullptr;
    static void (*disableOriginal)(void*, void*) = nullptr;
    static void (*destroyOriginal)(void*, void*) = nullptr;

    static bool InitialSerializedPreview(void* spawner) {
        __try {
            return spawner && At<void*>(spawner, O::SerializedTemplate) &&
                   At<void*>(spawner, O::GraphBinding) && At<unsigned char>(spawner, O::PreviewEnabled) &&
                   !At<unsigned char>(spawner, O::PreviewInProgress);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }
    static bool LoadState(void* state, int32_t* value, uintptr_t* owner, void** task) {
        __try {
            *value = At<int32_t>(state, O::AsyncState);
            *owner = At<uintptr_t>(state, O::LoadOwner);
            *task = At<void*>(state, O::InnerTask);
            return *owner != 0;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }
    static bool LoadSucceeded(void* task) {
        __try {
            // Task faulted/cancelled bits. Preserve native failure reporting;
            // discard queued previews when the load did not succeed.
            return task && (At<uint32_t>(task, O::TaskFlags) & 0x1600000) == 0x1000000;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }
    static void LoadMoveNext(void* state, void* method) {
        int32_t value = 0;
        uintptr_t owner = 0;
        void* task = nullptr;
        const bool known = LoadState(state, &value, &owner, &task);
        if (known && value == -1) {
            schedule.Begin(owner);
        }
        bool returned = false;
        __try {
            loadOriginal(state, method);
            returned = true;
        } __finally {
            if (known) {
                if (!returned) {
                    schedule.Finish(owner, false);
                } else if (LoadState(state, &value, &owner, &task) && value == -2) {
                    schedule.Finish(owner, LoadSucceeded(task));
                }
            }
        }
    }
    static void MasterUpdatePreview(void* spawner, void* method) {
        // Live traces identify CV2SpawnTemplate from serialized UGC previews.
        // Delay BEFORE native code consumes +148 or starts an async request;
        // no request exists to time out, retry or duplicate while waiting.
        if (InitialSerializedPreview(spawner) && schedule.Defer(reinterpret_cast<uintptr_t>(spawner))) {
            LogVerbose("[Circuits] deferred initial spawner preview during room load");
            return;
        }
        schedule.Cancel(reinterpret_cast<uintptr_t>(spawner));
        previewOriginal(spawner, method);
    }
    static void Update(void* spawner, void* method) {
        updateOriginal(spawner, method);
        // OnEnable registers this callback with the native update service and
        // holds its delegate. OnDisable/OnDestroy cancel our key before native
        // cleanup. Only the callback's current live object is ever replayed.
        if (schedule.Take(reinterpret_cast<uintptr_t>(spawner))) {
            if (InitialSerializedPreview(spawner)) {
                LogVerbose("[Circuits] resuming initial spawner preview after room load");
                previewOriginal(spawner, nullptr);
            }
        }
    }
    static void Disable(void* spawner, void* method) {
        schedule.Cancel(reinterpret_cast<uintptr_t>(spawner));
        disableOriginal(spawner, method);
    }
    static void Destroy(void* spawner, void* method) {
        schedule.Cancel(reinterpret_cast<uintptr_t>(spawner));
        destroyOriginal(spawner, method);
    }
    static bool Initialize() {
        // Exact decrypted runtime entries from the fingerprinted build; on-disk
        // GameAssembly code is encrypted and is not an instruction baseline.
        const unsigned char load[]{0x48, 0x89, 0x4C, 0x24, 0x08, 0x53, 0x56, 0x57,
                                   0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0xB0};
        const unsigned char preview[]{0x48, 0x89, 0x5C, 0x24, 0x10, 0x57, 0x48, 0x83,
                                      0xEC, 0x60, 0x80, 0x3D, 0x24, 0x28, 0x67, 0x0E};
        const unsigned char update[]{0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x80, 0x3D,
                                     0x85, 0xE8, 0x66, 0x0E, 0,    0x48, 0x8B, 0xD9};
        const unsigned char disable[]{0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x80, 0x3D,
                                      0x9F, 0x12, 0x67, 0x0E, 0,    0x48, 0x8B, 0xD9};
        const unsigned char destroy[]{0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74,
                                      0x24, 0x20, 0x48, 0x89, 0x4C, 0x24, 0x08, 0x57};
        struct Entry {
            uintptr_t rva;
            const unsigned char* bytes;
            size_t size;
            void* replacement;
            void** original;
            const char* name;
        };
        Entry entries[]{{M::LoadMoveNext, load, sizeof(load), reinterpret_cast<void*>(LoadMoveNext),
                         reinterpret_cast<void**>(&loadOriginal), "Circuits.SpawnerPreview.RoomLoad"},
                        {M::MasterUpdatePreview, preview, sizeof(preview),
                         reinterpret_cast<void*>(MasterUpdatePreview),
                         reinterpret_cast<void**>(&previewOriginal), "Circuits.SpawnerPreview.Defer"},
                        {M::Update, update, sizeof(update), reinterpret_cast<void*>(Update),
                         reinterpret_cast<void**>(&updateOriginal), "Circuits.SpawnerPreview.Update"},
                        {M::Disable, disable, sizeof(disable), reinterpret_cast<void*>(Disable),
                         reinterpret_cast<void**>(&disableOriginal), "Circuits.SpawnerPreview.Disable"},
                        {M::Destroy, destroy, sizeof(destroy), reinterpret_cast<void*>(Destroy),
                         reinterpret_cast<void**>(&destroyOriginal), "Circuits.SpawnerPreview.Destroy"}};
        for (const auto& entry : entries) {
            if (memcmp(reinterpret_cast<void*>(game + entry.rva), entry.bytes, entry.size)) {
                Log("[Circuits] spawner preview instruction mismatch: %s", entry.name);
                return false;
            }
        }
        if (!NativeCalls::Initialize()) {
            Log("[Circuits] spawner preview native-call bridge unavailable");
            return false;
        }
        for (const auto& entry : entries) {
            void* original = nullptr;
            if (!Hook(entry.rva, entry.replacement, &original, entry.name)) {
                return false;
            }
            *entry.original = NativeCalls::Native<void*>(reinterpret_cast<uintptr_t>(original));
        }
        return true;
    }
}
