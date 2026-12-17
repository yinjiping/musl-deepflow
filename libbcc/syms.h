/*
 * Copyright (c) 2016 GitHub, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef DEEPFLOW_LIBBCC_SYMS_H
#define DEEPFLOW_LIBBCC_SYMS_H

#include <algorithm>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <sys/types.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "bcc_proc.h"
#include "bcc_syms.h"
#include "bcc_symcache_stats.h"
#include "file_desc.h"

class ProcStat {
  char procfs_[32];
  ino_t inode_;
  ino_t getinode_();

public:
  ProcStat(int pid);
  bool is_stale();
  void reset() { inode_ = getinode_(); }
};

class SymbolCache {
public:
  virtual ~SymbolCache() = default;

  virtual void refresh() = 0;
  virtual bool resolve_addr(uint64_t addr, struct bcc_symbol *sym, bool demangle = true) = 0;
  virtual bool resolve_name(const char *module, const char *name,
                            uint64_t *addr) = 0;
  virtual bool get_stats(int, struct bcc_symcache_stats *) const { return false; }
};

class KSyms : SymbolCache {
  struct Symbol {
    Symbol(const char *name, const char *mod, uint64_t addr) : name(name), mod(mod), addr(addr) {}
    std::string name;
    std::string mod;
    uint64_t addr;

    bool operator<(const Symbol &rhs) const { return addr < rhs.addr; }
  };

  std::vector<Symbol> syms_;
  std::unordered_map<std::string, uint64_t> symnames_;
  static void _add_symbol(const char *, const char *, uint64_t, void *);

public:
  virtual bool resolve_addr(uint64_t addr, struct bcc_symbol *sym, bool demangle = true) override;
  virtual bool resolve_name(const char *unused, const char *name,
                            uint64_t *addr) override;
  virtual void refresh() override;
};

class ProcSyms : SymbolCache {
  template <typename T>
  class CacheAllocator {
    template <typename> friend class CacheAllocator;
    uint64_t *bytes_;

  public:
    using value_type = T;
    using size_type = size_t;
    using difference_type = std::ptrdiff_t;
    using pointer = T *;
    using const_pointer = const T *;
    using reference = T &;
    using const_reference = const T &;

    template <typename U> struct rebind {
      using other = CacheAllocator<U>;
    };

    explicit CacheAllocator(uint64_t *bytes = nullptr) noexcept : bytes_(bytes) {}

    template <typename U>
    CacheAllocator(const CacheAllocator<U> &other) noexcept : bytes_(other.bytes_) {}

    T *allocate(size_t count) {
      T *memory = std::allocator<T>().allocate(count);
      if (bytes_)
        *bytes_ += count * sizeof(T);
      return memory;
    }

    void deallocate(T *memory, size_t count) noexcept {
      if (bytes_)
        *bytes_ -= count * sizeof(T);
      std::allocator<T>().deallocate(memory, count);
    }

    template <typename U>
    bool operator==(const CacheAllocator<U> &other) const noexcept {
      return bytes_ == other.bytes_;
    }

    template <typename U>
    bool operator!=(const CacheAllocator<U> &other) const noexcept {
      return !(*this == other);
    }
  };

  using CacheString = std::basic_string<char, std::char_traits<char>, CacheAllocator<char>>;

  struct CacheStringHash {
    size_t operator()(const CacheString &name) const noexcept {
      uint64_t hash = 14695981039346656037ULL;
      for (unsigned char byte : name)
        hash = (hash ^ byte) * 1099511628211ULL;
      return hash;
    }
  };

  struct NameIdx {
    size_t section_idx;
    size_t str_table_idx;
    size_t str_len;
    bool debugfile;
  };

  struct Symbol {
    Symbol(const CacheString *name, uint64_t start, uint64_t size)
        : is_name_resolved(true), start(start), size(size) {
      data.name = name;
    }
    Symbol(size_t section_idx, size_t str_table_idx, size_t str_len, uint64_t start,
           uint64_t size, bool debugfile)
        : is_name_resolved(false), start(start), size(size) {
      data.name_idx.section_idx = section_idx;
      data.name_idx.str_table_idx = str_table_idx;
      data.name_idx.str_len = str_len;
      data.name_idx.debugfile = debugfile;
    }
    bool is_name_resolved;
    union {
      struct NameIdx name_idx;
      const CacheString *name{nullptr};
    } data;
    uint64_t start;
    uint64_t size;

    bool operator<(const struct Symbol& rhs) const {
      return start < rhs.start;
    }
  };

  using Symbols = std::vector<Symbol, CacheAllocator<Symbol>>;
  struct SharedSymbols;
  struct SharedAlias;

  enum class ModuleType {
    UNKNOWN,
    EXEC,
    SO,
    PERF_MAP,
    VDSO
  };

  struct Module {
    struct Range {
      uint64_t start;
      uint64_t end;
      uint64_t file_offset;
      Range(uint64_t s, uint64_t e, uint64_t f)
          : start(s), end(e), file_offset(f) {}
    };

    Module(const char *name, const char *path, struct bcc_symbol_option *option,
           uint64_t *allocated_bytes);
    // Symbols keep pointers into symnames_. Moving preserves those pointers.
    Module(Module &&) noexcept = default;
    Module &operator=(Module &&) = default;

    CacheString name_;
    CacheString path_;
    std::vector<Range, CacheAllocator<Range>> ranges_;
    bool loaded_;
    bcc_symbol_option *symbol_option_;
    ModuleType type_;

    // The file offset within the ELF of the SO's first text section.
    uint64_t elf_so_offset_;
    uint64_t elf_so_addr_;

    pid_t mapped_pid_ = 0;
    dev_t mapped_device_ = 0;
    ino_t mapped_inode_ = 0;
    std::shared_ptr<const SharedSymbols> shared_symbols_;
    std::shared_ptr<const SharedAlias> shared_alias_;

    std::unordered_set<CacheString, CacheStringHash, std::equal_to<CacheString>,
                       CacheAllocator<CacheString>> symnames_;
    using NameEntry = std::pair<const size_t, const CacheString *>;
    std::unordered_map<size_t, const CacheString *, std::hash<size_t>,
                       std::equal_to<size_t>, CacheAllocator<NameEntry>> shared_names_;
    Symbols syms_;

    void load_sym_table();
    std::shared_ptr<const SharedSymbols> load_shared_symbols();
    std::string map_file_path() const;
    const CacheString *load_symbol_name(const Symbol &symbol, const char *path);
    const CacheString *symbol_name(size_t index);

    bool contains(uint64_t addr, uint64_t &offset) const;
    uint64_t start() const { return ranges_.begin()->start; }

    bool find_addr(uint64_t offset, struct bcc_symbol *sym);
    bool find_name(const char *symname, uint64_t *addr);

    static int _add_symbol(const char *symname, uint64_t start, uint64_t size,
                           void *p);
    static int _add_symbol_lazy(size_t section_idx, size_t str_table_idx,
                                size_t str_len, uint64_t start, uint64_t size,
                                int debugfile, void *p);
  };

  int pid_;
  uint64_t allocated_bytes_ = 0;
  std::vector<Module, CacheAllocator<Module>> modules_;
  ProcStat procstat_;
  bcc_symbol_option symbol_option_;

  static int _add_module(mod_info *, int, void *);
  void load_modules();

public:
  ProcSyms(int pid, struct bcc_symbol_option *option = nullptr);
  ProcSyms(const ProcSyms &) = delete;
  ProcSyms &operator=(const ProcSyms &) = delete;
  virtual void refresh() override;
  virtual bool resolve_addr(uint64_t addr, struct bcc_symbol *sym, bool demangle = true) override;
  virtual bool resolve_name(const char *module, const char *name,
                            uint64_t *addr) override;
  bool get_stats(int pid, struct bcc_symcache_stats *stats) const override;
  static int get_shared_stats(struct bcc_symcache_stats *stats);
};

class BuildSyms {
  struct Symbol {
    Symbol(const std::string *name, uint64_t start, uint64_t size)
      :name(name), start(start), size(size) {}
    const std::string *name;
    uint64_t start;
    uint64_t size;

    bool operator<(const struct Symbol &rhs) const {
      return start < rhs.start;
    }
  };

  struct Module {
    Module(const char *module_name):
      module_name_(module_name),
      loaded_(false) {}
    const std::string module_name_;
    const std::string build_id_;
    bool loaded_;
    std::unordered_set<std::string> symnames_;
    std::vector<Symbol> syms_;
    bcc_symbol_option symbol_option_;

    bool load_sym_table();
    static int _add_symbol(const char *symname, uint64_t start, uint64_t size,
                            void *p);
    bool resolve_addr(uint64_t offset, struct bcc_symbol*, bool demangle=true);
  };

  std::unordered_map<std::string, std::unique_ptr<Module> > buildmap_;

public:
  BuildSyms() {}
  virtual ~BuildSyms() = default;
  virtual bool add_module(const std::string module_name);
  virtual bool resolve_addr(std::string build_id, uint64_t offset, struct bcc_symbol *sym, bool demangle = true);
};

#endif
