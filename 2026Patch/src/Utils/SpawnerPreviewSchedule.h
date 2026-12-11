#pragma once
#include <cstdint>
#include <mutex>
#include <set>

namespace SpawnerPreviewSchedule {
    // Keys are identities only. Replay always uses the live object supplied by
    // its native Update callback, never a retained managed pointer.
    class State {
      public:
        void Begin(uintptr_t owner) {
            std::lock_guard<std::mutex> lock(mutex);
            activeOwner = owner;
            loading = true;
            pending.clear();
        }
        void Finish(uintptr_t owner, bool success) {
            std::lock_guard<std::mutex> lock(mutex);
            if (activeOwner == owner) {
                loading = false;
                if (!success) {
                    pending.clear();
                }
            }
        }
        bool Defer(uintptr_t object) {
            std::lock_guard<std::mutex> lock(mutex);
            if (!loading || (!pending.count(object) && pending.size() >= 4096)) {
                return false;
            }
            pending.insert(object);
            return true;
        }
        bool Take(uintptr_t object) {
            std::lock_guard<std::mutex> lock(mutex);
            return !loading && pending.erase(object) != 0;
        }
        void Cancel(uintptr_t object) {
            std::lock_guard<std::mutex> lock(mutex);
            pending.erase(object);
        }

      private:
        std::mutex mutex;
        std::set<uintptr_t> pending;
        uintptr_t activeOwner = 0;
        bool loading = false;
    };
}
