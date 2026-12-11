// Included inside RR::Patches after the runtime helpers.
// Preallocate callback fallbacks during serialized initialization.
// Thunk lookup/allocation is unsynchronized; callers serialize access.
namespace NativeCalls {
    static void* sharedGate = nullptr;
    static std::map<uintptr_t, void*> thunks;
    template <class F> static F Native(uintptr_t address) {
        // Each thunk selects R10 and tail-jumps into a shared 64-byte Unity gate.
        // The gate forwards up to eight native arguments, including hidden ones.
        auto found = thunks.find(address);
        if (found != thunks.end()) {
            return reinterpret_cast<F>(found->second);
        }
        unsigned char code[]{0x49, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0,    0x48,
                             0xB8, 0,    0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
        memcpy(code + 2, &address, 8);
        memcpy(code + 12, &sharedGate, 8);
        void* block = VirtualAlloc(nullptr, sizeof(code), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!block) {
            throw std::bad_alloc();
        }
        memcpy(block, code, sizeof(code));
        DWORD old;
        if (!VirtualProtect(block, sizeof(code), PAGE_EXECUTE_READ, &old)) {
            throw std::bad_alloc();
        }
        FlushInstructionCache(GetCurrentProcess(), block, sizeof(code));
        thunks.emplace(address, block);
        return reinterpret_cast<F>(block);
    }
    static bool Initialize() {
        if (sharedGate) {
            return true;
        }
        if (gateCount + 2 > callGateLimit) {
            return false;
        }
        auto address =
            reinterpret_cast<unsigned char*>(unity + RR::Methods::Unity::CallGateArena + 32 * gateCount);
        for (size_t i = 0; i < 64; ++i) {
            if (address[i]) {
                return false;
            }
        }
        std::vector<unsigned char> code{0x48, 0x83, 0xEC, 0x48};
        for (int i = 0; i != 4; ++i) {
            int source = 0x70 + 8 * i;
            if (source < 128) {
                code.insert(code.end(), {0x48, 0x8B, 0x44, 0x24, static_cast<unsigned char>(source)});
            } else {
                code.insert(code.end(),
                            {0x48, 0x8B, 0x84, 0x24, static_cast<unsigned char>(source), 0, 0, 0});
            }
            code.insert(code.end(), {0x48, 0x89, 0x44, 0x24, static_cast<unsigned char>(0x20 + 8 * i)});
        }
        code.insert(code.end(), {0x41, 0xFF, 0xD2, 0x48, 0x83, 0xC4, 0x48, 0xC3});
        if (code.size() > 64) {
            return false;
        }
        DWORD old, ignored;
        if (!VirtualProtect(address, 64, PAGE_EXECUTE_READWRITE, &old)) {
            return false;
        }
        memcpy(address, code.data(), code.size());
        FlushInstructionCache(GetCurrentProcess(), address, 64);
        if (!VirtualProtect(address, 64, old, &ignored)) {
            return false;
        }
        sharedGate = address;
        gateCount += 2;
        return true;
    }
}
