#pragma once
#include <cstddef>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <jni.h>

namespace aml {
struct ModVersion {
  unsigned short major;
  unsigned short minor;
  unsigned short revision;
  unsigned short build;
};

class ModInfo {
  public:
  ModInfo(const char* guid, const char* name, int major, int minor, int patch, const char* author)
  {
    std::snprintf(this->szGUID, sizeof(this->szGUID), "%s", guid ? guid : "");
    std::snprintf(this->szName, sizeof(this->szName), "%s", name ? name : "");
    std::snprintf(this->szVersion, sizeof(this->szVersion), "%s", PROJECT_VERSION);
    std::snprintf(this->szAuthor, sizeof(this->szAuthor), "%s", author ? author : "");

    /* GUID should be lowercase. */
    for (std::size_t i = 0; this->szGUID[i] != '\0'; ++i) {
      this->szGUID[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(this->szGUID[i])));
    }

    version.major = major;
    version.minor = minor;
    version.revision = patch;
    version.build = 0;
  }
  inline const char* GUID() { return szGUID; }
  inline const char* Name() { return szName; }
  inline const char* VersionString() { return szVersion; }
  inline const char* Author() { return szAuthor; }
  inline unsigned short Major() { return version.major; }
  inline unsigned short Minor() { return version.minor; }
  inline unsigned short Revision() { return version.revision; }
  inline unsigned short Build() { return version.build; }

  private:
  char szGUID[48];
  char szName[48];
  char szVersion[24];
  char szAuthor[48];
  ModVersion version;
};

class IAML {
  public:
  /* AML 1.0.0.0 */
  virtual const char* GetCurrentGame() = 0;
  virtual const char* GetConfigPath() = 0;
  virtual bool HasMod(const char* szGUID) = 0;
  virtual bool HasModOfVersion(const char* szGUID, const char* szVersion) = 0;
  virtual uintptr_t GetLib(const char* szLib) = 0;
  virtual uintptr_t GetSym(void* handle, const char* sym) = 0;
  virtual bool Hook(void* handle, void* fnAddress, void** orgFnAddress = NULL) = 0;
  virtual bool HookPLT(void* handle, void* fnAddress, void** orgFnAddress = NULL) = 0;
  virtual int Unprot(uintptr_t handle, size_t len = 4096) = 0;
  virtual void Write(uintptr_t dest, uintptr_t src, size_t size) = 0;
  virtual void Read(uintptr_t src, uintptr_t dest, size_t size) = 0;
  virtual int PlaceNOP(uintptr_t addr, size_t count = 1) = 0;
  virtual int PlaceJMP(uintptr_t addr, uintptr_t dest) = 0;
  virtual int PlaceRET(uintptr_t addr) = 0;

  /* AML 1.0.0.4 */
  virtual const char* GetDataPath() = 0; // Path under /data/data/ for the current package.

  /* AML 1.0.0.5 */
  virtual const char* GetAndroidDataPath() = 0; // Example path: /sdcard/Android/data/<package>/files
  virtual uintptr_t GetSym(uintptr_t libAddr, const char* sym) = 0; // Overload that takes a library address instead of a handle.

  /* AML 1.0.0.6 */
  virtual uintptr_t GetLibLength(const char* szLib) = 0;
  virtual int Redirect(uintptr_t addr, uintptr_t to) = 0; // Redirect to "to" from "addr" while preserving the stack and registers.
  virtual void PlaceBL(uintptr_t addr, uintptr_t dest) = 0;
  virtual void PlaceBLX(uintptr_t addr, uintptr_t dest) = 0;
  virtual uintptr_t PatternScan(const char* pattern, const char* soLib) = 0;
  virtual uintptr_t PatternScan(const char* pattern, uintptr_t libStart, uintptr_t scanLen) = 0;

  /* AML 1.0.1 */
  virtual void PatchForThumb(bool forThumb) = 0;
  virtual const char* GetFeatures() = 0;
  virtual void HookVtableFunc(void* ptr, unsigned int funcNum, void* fnAddress, void** orgFnAddress = NULL, bool instantiate = false) = 0; // Use with care; this changes a vtable entry.
  virtual bool IsGameFaked() = 0;
  virtual const char* GetRealCurrentGame() = 0;
  virtual void* GetLibHandle(const char* soLib) = 0;
  virtual void* GetLibHandle(uintptr_t addr) = 0;
  // These xDL functions return 0 when xDL is not in use.
  // They are always available, so there is no need to check for them.
  virtual bool IsCorrectXDLHandle(void* ptr) = 0;
  virtual uintptr_t GetLibXDL(void* ptr) = 0;
  virtual uintptr_t GetAddrBaseXDL(uintptr_t addr) = 0;
  virtual size_t GetSymSizeXDL(void* ptr) = 0;
  virtual const char* GetSymNameXDL(void* ptr) = 0;

  /* AML 1.0.2 */
  virtual void ShowToast(bool longerDuration, const char* fmt, ...) = 0;
  virtual bool DownloadFile(const char* url, const char* saveto) = 0;
  virtual bool DownloadFileToData(const char* url, char* out, size_t outLen) = 0;
  virtual void FileMD5(const char* path, char* out, size_t out_len) = 0;
  virtual int GetModsLoadedCount() = 0;
  virtual JNIEnv* GetJNIEnvironment() = 0;
  virtual jobject GetAppContextObject() = 0;

  /* AML 1.0.2.1 */
  virtual bool HasModOfBiggerVersion(const char* szGUID, const char* szVersion) = 0;

  /* AML 1.0.4 */
  virtual void HookVtableFunc(void* ptr, unsigned int funcNum, unsigned int count, void* fnAddress, void** orgFnAddress = NULL, bool instantiate = false) = 0;
  virtual int PlaceNOP4(uintptr_t addr, size_t count = 1) = 0;
  virtual const char* GetAndroidDataRootPath() = 0; // Example path: /sdcard/Android/data/<package>, without the files subdirectory.
  virtual bool HookB(void* handle, void* fnAddress, void** orgFnAddress = NULL) = 0;
  virtual bool HookBL(void* handle, void* fnAddress, void** orgFnAddress = NULL) = 0;
  virtual bool HookBLX(void* handle, void* fnAddress, void** orgFnAddress = NULL) = 0;

  // Convenience wrappers
  inline void Write(uintptr_t dest, const char* str, size_t size) { Write(dest, (uintptr_t)str, size); }
  inline void Write(uintptr_t dest, const char* str) { Write(dest, (uintptr_t)str, strlen(str)); }
  inline void Write8(uintptr_t dest, uint8_t v)
  {
    uint8_t vPtr = v;
    Write(dest, (uintptr_t)&vPtr, 1);
  }
  inline void Write16(uintptr_t dest, uint16_t v)
  {
    uint16_t vPtr = v;
    Write(dest, (uintptr_t)&vPtr, 2);
  }
  inline void Write32(uintptr_t dest, uint32_t v)
  {
    uint32_t vPtr = v;
    Write(dest, (uintptr_t)&vPtr, 4);
  }
  inline void WriteAddr(uintptr_t dest, uintptr_t addr)
  {
    uintptr_t addrPtr = addr;
    Write(dest, (uintptr_t)&addrPtr, sizeof(uintptr_t));
  }
  inline void WriteAddr(uintptr_t dest, void* addr)
  {
    uintptr_t addrPtr = (uintptr_t)addr;
    Write(dest, (uintptr_t)&addrPtr, sizeof(uintptr_t));
  }
  // Use these helpers to read or replace an object's vtable directly.
  inline void** GetVtable(void* ptr) { return *(void***)ptr; }
  inline void SetVtable(void* ptr, void** vtable) { *(void***)ptr = vtable; }
};
}
