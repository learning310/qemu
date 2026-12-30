tests = []

minilib_dir = meson.current_source_dir() / '..' / '..' / 'minilib'
minilib_printf = files(minilib_dir / 'printf.c')[0]
link_script = files('kernel.ld')[0]
boot = files('boot.S')[0]
cflags = ['-nostdlib',
          '-ffreestanding',
          '-Wa,--noexecstack',
          '-I', minilib_dir, minilib_printf, boot,
          '-Wl,-T', link_script,
          '-Wl,-melf_x86_64',
          '-Wl,--no-warn-rwx-segments',
          '-Wl,--build-id=none',
          '-lgcc']
qemu_def_args = ['-display', 'none',
                 '-device', 'isa-debugcon,chardev=stdio',
                 '-chardev', 'stdio,id=stdio',
                 '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x4',
                 '-kernel']

# Multi arch tests
multi_src = []
foreach t: tcg_tests['multiarch-softmmu']['tests']
  foreach src, setup: t
    new_cflags = cflags
    if fs.stem(src) == 'memory'
      new_cflags += '-DCHECK_UNALIGNED=1'
    endif
    if src not in multi_src
      setup += {'cflags': [new_cflags]}
      multi_src += src
    endif
    tests += {src: setup + {'qemu_args': qemu_def_args}}
  endforeach
endforeach

fred_cflags = cflags + ['-mno-red-zone', '-mno-sse', '-mno-sse2']
fred_qemu_args = ['-monitor', 'none', '-cpu', 'max'] + qemu_def_args
check_fred_test = find_program('./check-fred-test.py')

tests += {
  'patch-target.c': {
    'cflags': cflags,
    'qemu_args': qemu_def_args,
    'plugin_test': {
      'plugin': 'patch',
      'args': ['target=ffc0', 'patch=9090', 'use_hwaddr=true'],
    },
    'wrapper': [prog_check_plugin_output,
                find_program('./validate-patch.py')]
  },
  'test-cr4.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-cr4: PASS', '--'],
  },
  'test-wrmsrns.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'wrmsrns=1',
                '--expect', 'test-wrmsrns: PASS', '--'],
  },
  'test-lkgs.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'lkgs=1',
                '--expect', 'test-lkgs: PASS', '--'],
  },
  'test-fred-msrs.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'fred=1 vaddr_bits=57',
                '--expect', 'test-fred-msrs: PASS', '--'],
  },
  'test-fred-delivery.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-delivery: PASS', '--'],
  },
  'test-erets.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-erets: PASS', '--'],
  },
  'test-eretu.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-eretu: PASS', '--'],
  },
  'test-fred-syscall.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-syscall: PASS', '--'],
  },
  'test-fred-sysret.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-sysret: PASS', '--'],
  },
  'test-fred-far-xfer.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-far-xfer: PASS', '--'],
  },
  'test-fred-swapgs.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-swapgs: PASS', '--'],
  },
  'test-fred-nmi.c': {
    'cflags': fred_cflags,
    'qemu_args': fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-nmi: PASS', '--'],
  },
  'test-fred-rsm.c': {
    'cflags': fred_cflags,
    'qemu_args': ['-machine', 'pc,smm=off', '-no-reboot'] + fred_qemu_args,
    'wrapper': [check_fred_test,
                '--expect', 'test-fred-rsm (cpl0-compat): valid RSM ok',
                '--forbid', 'UNEXPECTED',
                '--expect-reset', 'RSM shutdown due to invalid FRED state',
                '--'],
  },
  'test-fred-triple-fault.c': {
    'cflags': fred_cflags,
    'qemu_args': ['-no-reboot'] + fred_qemu_args,
    'wrapper': [check_fred_test,
                '--expect', 'test-fred-triple-fault: triggering',
                '--expect-reset', 'Triple fault',
                '--'],
  },
  'test-fred-svm.c': {
    'cflags': fred_cflags,
    'qemu_args': ['-monitor', 'none', '-cpu', 'max,+svm'] + qemu_def_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-svm: PASS', '--'],
  },
  'test-fred-rsm-sti.c': {
    'cflags': fred_cflags,
    'qemu_args': ['-machine', 'pc,smm=off', '-no-reboot'] + fred_qemu_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-rsm-sti: PASS', '--'],
  },
}

tests += {
  'test-wrmsrns.c': {
    'test_name': 'test-wrmsrns-disabled',
    'qemu_args': ['-monitor', 'none', '-cpu', 'max,-wrmsrns'] + qemu_def_args,
    'wrapper': [check_fred_test, '--expect', 'wrmsrns=0',
                '--expect', 'test-wrmsrns: PASS', '--'],
  },
}

tests += {
  'test-lkgs.c': {
    'test_name': 'test-lkgs-disabled',
    'qemu_args': ['-monitor', 'none', '-cpu', 'max,-lkgs'] + qemu_def_args,
    'wrapper': [check_fred_test, '--expect', 'lkgs=0',
                '--expect', 'test-lkgs: PASS', '--'],
  },
}

tests += {
  'test-fred-msrs.c': {
    'test_name': 'test-fred-msrs-la48',
    'qemu_args': ['-monitor', 'none', '-cpu', 'max,-la57'] + qemu_def_args,
    'wrapper': [check_fred_test, '--expect', 'fred=1 vaddr_bits=48',
                '--expect', 'test-fred-msrs: PASS', '--'],
  },
}

tests += {
  'test-fred-msrs.c': {
    'test_name': 'test-fred-msrs-disabled',
    'qemu_args': ['-monitor', 'none', '-cpu', 'max,-fred'] + qemu_def_args,
    'wrapper': [check_fred_test, '--expect', 'fred=0 vaddr_bits=57',
                '--expect', 'test-fred-msrs: PASS', '--'],
  },
}

tests += {
  'test-fred-syscall.c': {
    'test_name': 'test-fred-syscall-intel',
    'qemu_args': ['-monitor', 'none', '-cpu', 'max,vendor=GenuineIntel'] + qemu_def_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-syscall: PASS', '--'],
  },
}

tests += {
  'test-fred-sysret.c': {
    'test_name': 'test-fred-sysret-intel',
    'qemu_args': ['-monitor', 'none', '-cpu', 'max,vendor=GenuineIntel'] + qemu_def_args,
    'wrapper': [check_fred_test, '--expect', 'test-fred-sysret: PASS', '--'],
  },
}

tests += {
  'test-fred-rsm.c': {
    'exe_name': 'test-fred-rsm-lma0',
    'cflags': fred_cflags + ['-DFRED_RSM_CASE=2'],
    'qemu_args': ['-machine', 'pc,smm=off', '-no-reboot'] + fred_qemu_args,
    'wrapper': [check_fred_test,
                '--expect', 'test-fred-rsm (lma0): valid RSM ok',
                '--forbid', 'UNEXPECTED',
                '--expect-reset', 'RSM shutdown due to invalid FRED state',
                '--'],
  },
}

tests += {
  'test-fred-rsm.c': {
    'exe_name': 'test-fred-rsm-cpl1',
    'cflags': fred_cflags + ['-DFRED_RSM_CASE=3'],
    'qemu_args': ['-machine', 'pc,smm=off', '-no-reboot'] + fred_qemu_args,
    'wrapper': [check_fred_test,
                '--expect', 'test-fred-rsm (cpl1): valid RSM ok',
                '--forbid', 'UNEXPECTED',
                '--expect-reset', 'RSM shutdown due to invalid FRED state',
                '--'],
  },
}

tests += {
  'test-fred-rsm.c': {
    'exe_name': 'test-fred-rsm-cpl3-iopl',
    'cflags': fred_cflags + ['-DFRED_RSM_CASE=4'],
    'qemu_args': ['-machine', 'pc,smm=off', '-no-reboot'] + fred_qemu_args,
    'wrapper': [check_fred_test,
                '--expect', 'test-fred-rsm (cpl3-iopl): valid RSM ok',
                '--forbid', 'UNEXPECTED',
                '--expect-reset', 'RSM shutdown due to invalid FRED state',
                '--'],
  },
}

if 'qemu-system-x86_64' in emulators
  tcg_tests += {
    'x86_64-softmmu': {
      'cc': 'x86_64-linux-gnu-gcc',
      'cc_alt': ['x86_64-redhat-linux-gcc', 'x86_64-elf-gcc'],
      'cc_dockerfile': 'debian-amd64-cross',
      'folder': 'x86_64/system',
      'gdb_arch': 'x86_64',
      'qemu': emulators['qemu-system-x86_64'],
      'tests': tests,
    }
  }
endif
