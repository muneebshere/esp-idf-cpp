#!/usr/bin/env python3
"""
Phase 2 Workstream 2.0: Clean-Room Input Packager & Accounting Verifier.

Reads Phase 0 manifests and Phase 1 core ledger:
  - docs/phase0/idf_v61_header_manifest.json
  - docs/phase0/idf_v61_test_manifest.json
  - docs/phase0/layer_c_decisions.json
  - docs/phase1/C01_core_test_ledger.json

Emits 20 clean-room segregated JSON files under docs/phase2/inputs/:
  - <Chunk>_leg2_surface.json  (ZERO test_apps/ paths)
  - <Chunk>_leg1_tests.json    (ZERO components/idf_cpp* paths)
for the 10 Phase 2 chunks: C01_rem, C02A, C02B, C03, C04, C05, C06, C07, C08, C18,
plus docs/phase2/inputs/phase2_accounting_summary.json.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_IDF_PATH = Path(r"${IDF_PATH}")
DEFAULT_OUT_DIR = WORKSPACE_ROOT / "docs" / "phase2" / "inputs"

PHASE2_CHUNKS = [
    "C01_rem",
    "C02A",
    "C02B",
    "C03",
    "C04",
    "C05",
    "C06",
    "C07",
    "C08",
    "C18",
]

CHUNK_TO_MANIFEST_ID = {ch: ("C01" if ch == "C01_rem" else ch) for ch in PHASE2_CHUNKS}

# 26 headers already covered in Phase 1 (idf_cpp_core) inside C01
CORE_EXACT_PATHS = {
    "components/esp_rom/include/esp_rom_sys.h",
    "components/soc/include/soc/soc_caps_eval.h",
    "components/soc/esp32/include/soc/soc_caps.h",
    "components/soc/esp32s2/include/soc/soc_caps.h",
    "components/soc/esp32s3/include/soc/soc_caps.h",
}
CORE_FULL_COMPONENTS = {"esp_common", "log"}

# Authoritative 10-Chunk -> 27-Component Mapping (09_PHASE_2_EXECUTION_PLAN.md)
CHUNK_SPECS: dict[str, dict[str, Any]] = {
    "C01_rem": {
        "wave": "2A",
        "tier": 1,
        "title": "System, eFuse & Console (Remainder of C01 excluding idf_cpp_core)",
        "components": [
            {
                "domain": "sys",
                "component": "idf_cpp_sys",
                "namespace": "idf_cpp::sys",
                "idf_requires": ["idf_cpp_core", "esp_system", "esp_app_format", "esp_bootloader_format", "esp_stdio"],
                "target_conditional_requires": ["esp_usb_cdc_rom_console (S1 USB-CDC ROM console)"],
                "key_abstractions": "Reset/restart/MAC/chip-id/shutdown hooks, TaskWdt user/subscription RAII, AppDesc / BootloaderDesc, stdio/CDC-ACM console config, Libunwind guard",
                "assigned_polyfills": [],
                "plan_header_note": "10 (935 LOC) + 3 clk_tree_defs (1,476 LOC) + 1 esp_usb_cdc_rom_console (68 LOC) = 14 headers (2,479 LOC)",
            },
            {
                "domain": "efuse",
                "component": "idf_cpp_efuse",
                "namespace": "idf_cpp::efuse",
                "idf_requires": ["idf_cpp_core", "efuse"],
                "target_conditional_requires": [],
                "key_abstractions": "EfuseField descriptors, BatchBurnGuard (fail-safe rollback/commit), read/write/coding-scheme Result APIs, S0 vs S1 block/purpose enums",
                "assigned_polyfills": [],
                "plan_header_note": "9 efuse + 1 hal/efuse_hal.h = 10 headers (2,116 LOC)",
            },
            {
                "domain": "console",
                "component": "idf_cpp_console",
                "namespace": "idf_cpp::console",
                "idf_requires": ["idf_cpp_core", "console"],
                "target_conditional_requires": [],
                "key_abstractions": "Repl RAII session, ConsoleCommand argtable-safe wrapper, history/prompt config",
                "assigned_polyfills": [],
                "plan_header_note": "1 header (466 LOC)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/api-conventions.rst",
            "docs/en/api-reference/error-codes.rst",
            "docs/en/api-reference/peripherals/clk_tree.rst",
            "docs/en/api-reference/system/app_image_format.rst",
            "docs/en/api-reference/system/bootloader_image_format.rst",
            "docs/en/api-reference/system/chip_revision.rst",
            "docs/en/api-reference/system/console.rst",
            "docs/en/api-reference/system/efuse.rst",
            "docs/en/api-reference/system/inc/espefuse_summary_ESP32.rst",
            "docs/en/api-reference/system/inc/espefuse_summary_ESP32-S2.rst",
            "docs/en/api-reference/system/inc/espefuse_summary_ESP32-S3.rst",
            "docs/en/api-reference/system/misc_system_api.rst",
            "docs/en/api-reference/system/system_time.rst",
            "docs/en/api-reference/system/wdts.rst",
        ],
        "api_guide_rst": [
            "docs/en/api-guides/fatal-errors.rst",
            "docs/en/api-guides/stdio.rst",
            "docs/en/api-guides/usb-serial-jtag-console.rst",
        ],
    },
    "C02A": {
        "wave": "2A",
        "tier": 1,
        "title": "FreeRTOS Core, Tasks, Queues, Semaphores, IPC & Hooks",
        "components": [
            {
                "domain": "rtos",
                "component": "idf_cpp_rtos",
                "namespace": "idf_cpp::rtos",
                "idf_requires": ["idf_cpp_core", "freertos", "esp_system", "pthread"],
                "target_conditional_requires": ["S1 IPC/IPC-ISR capabilities where SOC_* applies"],
                "key_abstractions": "Task/PinnedTask, Mutex/RecursiveMutex/Semaphore/Queue<T>, IsrContext ISR-safe vs Task-only overloads, IpcCall/Spinlock, FreeRTOS hooks & shared-stack execution (note: freertos/FreeRTOS.h // IWYU pragma: keep first)",
                "assigned_polyfills": [],
                "plan_header_note": "9 headers in C02A (8,304 LOC) + 16 active & 1 Layer C in C02B (shared idf_cpp_rtos component)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/system/esp_function_with_shared_stack.rst",
            "docs/en/api-reference/system/freertos.rst",
            "docs/en/api-reference/system/freertos_additions.rst",
            "docs/en/api-reference/system/freertos_idf.rst",
            "docs/en/api-reference/system/ipc.rst",
        ],
        "api_guide_rst": [
            "docs/en/api-guides/thread-local-storage.rst",
        ],
    },
    "C02B": {
        "wave": "2A",
        "tier": 1,
        "title": "FreeRTOS Timers/Buffers/Config, Pthreads, Event Loop & High-Res Timer",
        "components": [
            {
                "domain": "rtos",
                "component": "idf_cpp_rtos",
                "namespace": "idf_cpp::rtos",
                "idf_requires": ["idf_cpp_core", "freertos", "esp_system", "pthread", "esp_ringbuf", "rt"],
                "target_conditional_requires": [],
                "key_abstractions": "RingBuffer<T>/StreamBuffer/MessageBuffer/EventGroup/SoftwareTimer/mqueue/ScopedPthreadConfig (completes idf_cpp_rtos together with C02A)",
                "assigned_polyfills": [],
                "plan_header_note": "14 freertos + 1 esp_ringbuf + 1 rt/mqueue + 1 Layer C esp_pthread.h (95 LOC) = 16 active + 1 Layer C",
            },
            {
                "domain": "event",
                "component": "idf_cpp_event",
                "namespace": "idf_cpp::event",
                "idf_requires": ["idf_cpp_core", "esp_event"],
                "target_conditional_requires": [],
                "key_abstractions": "EventLoop (Seam #2), EventSubscription RAII token, typed post<EventDescriptor>(payload) & register_handler",
                "assigned_polyfills": [],
                "plan_header_note": "3 headers (553 LOC)",
            },
            {
                "domain": "timer",
                "component": "idf_cpp_timer",
                "namespace": "idf_cpp::timer",
                "idf_requires": ["idf_cpp_core", "esp_timer"],
                "target_conditional_requires": [],
                "key_abstractions": "HighResTimer (std::chrono, TypestateHandle, TaskCallback vs IsrCallback dispatch method guard), now() time point",
                "assigned_polyfills": [],
                "plan_header_note": "1 header (463 LOC)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/system/esp_event.rst",
            "docs/en/api-reference/system/esp_timer.rst",
            "docs/en/api-reference/system/freertos.rst",
            "docs/en/api-reference/system/freertos_additions.rst",
            "docs/en/api-reference/system/freertos_idf.rst",
            "docs/en/api-reference/system/pthread.rst",
            "docs/en/api-reference/system/system_time.rst",
        ],
        "api_guide_rst": [],
    },
    "C03": {
        "wave": "2B",
        "tier": 1,
        "title": "Memory, Heap, MMU, PSRAM, Cache & DMA",
        "components": [
            {
                "domain": "mem",
                "component": "idf_cpp_mem",
                "namespace": "idf_cpp::mem",
                "idf_requires": ["idf_cpp_core", "heap", "esp_mm", "esp_psram"],
                "target_conditional_requires": [],
                "key_abstractions": "CapsAllocator<Caps> / DmaBuffer<T>, MmuRegion / CacheSync (esp_cache_msync), PsramInfo / S0 HimemWindow RAII, heap trace/info guards",
                "assigned_polyfills": [],
                "plan_header_note": "10 headers (1,968 LOC)",
            },
            {
                "domain": "dma",
                "component": "idf_cpp_dma",
                "namespace": "idf_cpp::dma",
                "idf_requires": ["idf_cpp_core", "esp_driver_dma"],
                "target_conditional_requires": ["S1 GDMA/CP_DMA/CRC/AsyncMemcpy capabilities"],
                "key_abstractions": "Seam #1 DMA Channel/Descriptors/Buffer Alignment, AsyncMemcpy Polyfill #5 (GDMA/CP_DMA on S1, transparent SW fallback on S0 w/ is_hw_accelerated()), AsyncCrc (S1 concepts)",
                "assigned_polyfills": [
                    {
                        "id": "Polyfill #5",
                        "symbol": "idf_cpp::dma::AsyncMemcpy",
                        "s0_strategy": "Transparent synchronous/memcpy fallback with is_hw_accelerated() == false",
                        "s1_strategy": "esp_async_memcpy (CP_DMA on esp32s2, GDMA on esp32s3) with is_hw_accelerated() == true",
                    }
                ],
                "plan_header_note": "3 headers (380 LOC)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/peripherals/async_crc.rst",
            "docs/en/api-reference/peripherals/async_memcpy.rst",
            "docs/en/api-reference/system/heap_debug.rst",
            "docs/en/api-reference/system/himem.rst",
            "docs/en/api-reference/system/mem_alloc.rst",
            "docs/en/api-reference/system/mm.rst",
            "docs/en/api-reference/system/mm_sync.rst",
        ],
        "api_guide_rst": [
            "docs/en/api-guides/external-ram.rst",
            "docs/en/api-guides/flash_psram_config.rst",
            "docs/en/api-guides/memory-types.rst",
        ],
    },
    "C04": {
        "wave": "2B",
        "tier": 1,
        "title": "Power Management, Clocks, Interrupts, ULP & Diagnostics",
        "components": [
            {
                "domain": "pm",
                "component": "idf_cpp_pm",
                "namespace": "idf_cpp::pm",
                "idf_requires": ["idf_cpp_core", "esp_pm", "esp_hw_support", "esp_coex", "esp_driver_gpio"],
                "target_conditional_requires": [],
                "key_abstractions": "PmLock & Sleep/Wakeup (Seam #6), IntrHandle (esp_intr_alloc), ClkTree, Brownout, Random, Crc, SignalRoute Polyfill #2 (S0+S1 GPIO-Matrix internal loopback; ETM-ready concept), Coex",
                "assigned_polyfills": [
                    {
                        "id": "Polyfill #2",
                        "symbol": "idf_cpp::hw::SignalRoute (exported via idf_cpp_pm / idf_cpp::pm)",
                        "s0_strategy": "GPIO-Matrix internal loopback (SOC_ETM_SUPPORTED undef on esp32)",
                        "s1_strategy": "GPIO-Matrix internal loopback (ADR-009 empirical probe: SOC_ETM_SUPPORTED begins at S2+ RISC-V; ETM-ready concept)",
                    }
                ],
                "plan_header_note": "26 headers (4,678 LOC; references C01_rem clk_tree_defs.h)",
            },
            {
                "domain": "ulp",
                "component": "idf_cpp_ulp",
                "namespace": "idf_cpp::ulp",
                "idf_requires": ["idf_cpp_core", "ulp"],
                "target_conditional_requires": ["SOC_ULP_RISCV_SUPPORTED (esp32s2/esp32s3)"],
                "key_abstractions": "UlpFsm (S0+S1) vs UlpRiscv (S1 esp32s2/esp32s3 gated via SOC_ULP_RISCV_SUPPORTED), RtcWakeStub, shared-lock/ADC helpers",
                "assigned_polyfills": [],
                "plan_header_note": "18 headers (3,996 LOC)",
            },
            {
                "domain": "diag",
                "component": "idf_cpp_diag",
                "namespace": "idf_cpp::diag",
                "idf_requires": ["idf_cpp_core", "app_trace", "esp_trace", "espcoredump", "perfmon", "esp_gdbstub"],
                "target_conditional_requires": [],
                "key_abstractions": "AppTrace host/SYSVIEW, EspTrace, CoreDump summary reader, Xtensa Perfmon counters, GdbStub",
                "assigned_polyfills": [],
                "plan_header_note": "19 headers (1,891 LOC)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/peripherals/clk_tree.rst",
            "docs/en/api-reference/system/app_trace.rst",
            "docs/en/api-reference/system/inc/power_management_esp32.rst",
            "docs/en/api-reference/system/inc/power_management_esp32s2.rst",
            "docs/en/api-reference/system/inc/power_management_esp32s3.rst",
            "docs/en/api-reference/system/internal-unstable.rst",
            "docs/en/api-reference/system/intr_alloc.rst",
            "docs/en/api-reference/system/perfmon.rst",
            "docs/en/api-reference/system/power_management.rst",
            "docs/en/api-reference/system/random.rst",
            "docs/en/api-reference/system/sleep_modes.rst",
            "docs/en/api-reference/system/ulp.rst",
            "docs/en/api-reference/system/ulp-fsm.rst",
            "docs/en/api-reference/system/ulp-risc-v.rst",
            "docs/en/api-reference/system/ulp_instruction_set.rst",
            "docs/en/api-reference/system/ulp_macros.rst",
        ],
        "api_guide_rst": [
            "docs/en/api-guides/app_trace.rst",
            "docs/en/api-guides/coexist.rst",
            "docs/en/api-guides/core_dump.rst",
            "docs/en/api-guides/core_dump_internals.rst",
            "docs/en/api-guides/deep-sleep-stub.rst",
            "docs/en/api-guides/hlinterrupts.rst",
            "docs/en/api-guides/jtag-debugging/index.rst",
        ],
    },
    "C05": {
        "wave": "2C",
        "tier": 2,
        "title": "GPIO, Analog (ADC/DAC/SDM) & Sensors (Touch/Temperature)",
        "components": [
            {
                "domain": "gpio",
                "component": "idf_cpp_gpio",
                "namespace": "idf_cpp::gpio",
                "idf_requires": ["idf_cpp_core", "esp_driver_gpio"],
                "target_conditional_requires": ["SOC_DEDICATED_GPIO_SUPPORTED (esp32s2/esp32s3)"],
                "key_abstractions": "DigitalOut/DigitalIn/InterruptPin (IsrCallback), RtcGpio, GlitchFilter, PinBundle Polyfill #1 (dedic_gpio CSR on S1 / atomic GPIO.out_w1ts/w1tc/in on S0)",
                "assigned_polyfills": [
                    {
                        "id": "Polyfill #1",
                        "symbol": "idf_cpp::gpio::PinBundle",
                        "s0_strategy": "Atomic GPIO.out_w1ts / GPIO.out_w1tc / GPIO.in bitmasks on esp32",
                        "s1_strategy": "dedic_gpio CPU CSR instructions on esp32s2/esp32s3",
                    }
                ],
                "plan_header_note": "11 headers (1,804 LOC: 4 esp_driver_gpio + 5 esp_hal_gpio + 2 rtc_io_channel.h)",
            },
            {
                "domain": "analog",
                "component": "idf_cpp_analog",
                "namespace": "idf_cpp::analog",
                "idf_requires": ["idf_cpp_core", "esp_adc", "esp_driver_sdm"],
                "target_conditional_requires": ["esp_driver_dac (S0 esp32 & S1 esp32s2; concept-gated HasDac)"],
                "key_abstractions": "AdcOneshot, AdcContinuous (DMA AsyncTransferHandle), AdcCalibration (LineFit/CurveFit S0/S1 schemes), AdcFilter/Monitor, DacChannel (HasDac), SdmChannel, AnalogOutput Polyfill #4 (DAC/SDM/LEDC)",
                "assigned_polyfills": [
                    {
                        "id": "Polyfill #4",
                        "symbol": "idf_cpp::analog::AnalogOutput",
                        "s0_strategy": "DacChannel (esp32/esp32s2) or SdmChannel/PwmDacChannel",
                        "s1_strategy": "DacChannel (esp32s2) or SdmChannel/PwmDacChannel (esp32s3)",
                    }
                ],
                "plan_header_note": "23 headers (2,164 LOC: 10 esp_adc + 4 dac + 1 sdm + 2 hal_ana_conv + 1 hal_gpio/sdm_types + 5 soc channel headers)",
            },
            {
                "domain": "sens",
                "component": "idf_cpp_sens",
                "namespace": "idf_cpp::sens",
                "idf_requires": ["idf_cpp_core", "esp_driver_touch_sens"],
                "target_conditional_requires": ["esp_driver_tsens (S1 esp32s2/esp32s3; concept-gated HasTempSensor)"],
                "key_abstractions": "TouchController / TouchChannel (unifying v1 esp32 & v2 esp32s2/s3), TemperatureSensor (S1 HasTempSensor)",
                "assigned_polyfills": [],
                "plan_header_note": "6 headers (1,350 LOC: 4 esp_driver_touch_sens + 1 esp_driver_tsens + 1 hal/temperature_sensor_types.h)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/peripherals/adc/adc_calibration.rst",
            "docs/en/api-reference/peripherals/adc/adc_continuous.rst",
            "docs/en/api-reference/peripherals/adc/adc_oneshot.rst",
            "docs/en/api-reference/peripherals/adc/index.rst",
            "docs/en/api-reference/peripherals/cap_touch_sens.rst",
            "docs/en/api-reference/peripherals/dac.rst",
            "docs/en/api-reference/peripherals/dedic_gpio.rst",
            "docs/en/api-reference/peripherals/gpio.rst",
            "docs/en/api-reference/peripherals/sdm.rst",
            "docs/en/api-reference/peripherals/temp_sensor.rst",
        ],
        "api_guide_rst": [],
    },
    "C06": {
        "wave": "2C",
        "tier": 2,
        "title": "Serial & Buses (UART, I2C, SPI, TWAI, USB Serial/JTAG)",
        "components": [
            {
                "domain": "uart",
                "component": "idf_cpp_uart",
                "namespace": "idf_cpp::uart",
                "idf_requires": ["idf_cpp_core", "esp_driver_uart"],
                "target_conditional_requires": ["SOC_UHCI_SUPPORTED (S1 DMA UART)"],
                "key_abstractions": "UartPort (UniqueHandle), UartEventQueue, RS485/wakeup/VFS/select adapters, UhciController (S1 DMA UART)",
                "assigned_polyfills": [],
                "plan_header_note": "11 headers (1,812 LOC)",
            },
            {
                "domain": "i2c",
                "component": "idf_cpp_i2c",
                "namespace": "idf_cpp::i2c",
                "idf_requires": ["idf_cpp_core", "esp_driver_i2c"],
                "target_conditional_requires": [],
                "key_abstractions": "I2cMasterBus (ParentAnchor<I2cBusTag>) + I2cDevice (ChildHandle), I2cSlaveDevice, typed probing & std::chrono timeouts",
                "assigned_polyfills": [],
                "plan_header_note": "4 headers (798 LOC)",
            },
            {
                "domain": "spi",
                "component": "idf_cpp_spi",
                "namespace": "idf_cpp::spi",
                "idf_requires": ["idf_cpp_core", "esp_driver_spi"],
                "target_conditional_requires": [],
                "key_abstractions": "SpiBus (ParentAnchor<SpiBusTag>) + SpiDevice (ChildHandle), DMA transaction lifetime pinning, SpiSlave / SpiSlaveHd",
                "assigned_polyfills": [],
                "plan_header_note": "5 headers (1,153 LOC)",
            },
            {
                "domain": "twai",
                "component": "idf_cpp_twai",
                "namespace": "idf_cpp::twai",
                "idf_requires": ["idf_cpp_core", "esp_driver_twai"],
                "target_conditional_requires": [],
                "key_abstractions": "TwaiNode (TypestateHandle), TwaiFrame, bit-timing calculator, error/bus-off recovery handlers",
                "assigned_polyfills": [],
                "plan_header_note": "4 headers (560 LOC)",
            },
            {
                "domain": "usb_serial",
                "component": "idf_cpp_usb_serial",
                "namespace": "idf_cpp::usb_serial",
                "idf_requires": ["idf_cpp_core"],
                "target_conditional_requires": ["esp_driver_usb_serial_jtag (S1 esp32s3 via CONFIG_SOC_USB_SERIAL_JTAG_SUPPORTED)"],
                "key_abstractions": "UsbSerialJtag driver/VFS/select guards strictly concept-gated on HasUsbSerialJtag (false on S0/s2, active on s3)",
                "assigned_polyfills": [],
                "plan_header_note": "3 headers (251 LOC)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/peripherals/i2c.rst",
            "docs/en/api-reference/peripherals/spi_features.rst",
            "docs/en/api-reference/peripherals/spi_master.rst",
            "docs/en/api-reference/peripherals/spi_slave.rst",
            "docs/en/api-reference/peripherals/spi_slave_hd.rst",
            "docs/en/api-reference/peripherals/twai.rst",
            "docs/en/api-reference/peripherals/uart.rst",
            "docs/en/api-reference/peripherals/uhci.rst",
        ],
        "api_guide_rst": [
            "docs/en/api-guides/usb-serial-jtag-console.rst",
        ],
    },
    "C07": {
        "wave": "2D",
        "tier": 2,
        "title": "Timers, PWM (LEDC/MCPWM), Pulse Counter, RMT & Parallel TX (Shared)",
        "components": [
            {
                "domain": "gptimer",
                "component": "idf_cpp_gptimer",
                "namespace": "idf_cpp::gptimer",
                "idf_requires": ["idf_cpp_core", "esp_driver_gptimer"],
                "target_conditional_requires": [],
                "key_abstractions": "GpTimer (TypestateHandle: Created->Enabled->Running), alarm IsrCallback, resolution/count units",
                "assigned_polyfills": [],
                "plan_header_note": "3 headers (363 LOC)",
            },
            {
                "domain": "pwm",
                "component": "idf_cpp_pwm",
                "namespace": "idf_cpp::pwm",
                "idf_requires": ["idf_cpp_core", "esp_driver_ledc", "esp_driver_mcpwm"],
                "target_conditional_requires": [],
                "key_abstractions": "LedcTimer + LedcChannel (HW fade/duty), McpwmTimer -> Operator -> Comparator/Generator/Capture/Fault/Sync (ParentAnchor/ChildHandle)",
                "assigned_polyfills": [],
                "plan_header_note": "12 headers (2,447 LOC; 2,446 in plan table summary)",
            },
            {
                "domain": "pcnt",
                "component": "idf_cpp_pcnt",
                "namespace": "idf_cpp::pcnt",
                "idf_requires": ["idf_cpp_core", "esp_driver_pcnt"],
                "target_conditional_requires": [],
                "key_abstractions": "PcntUnit (ParentAnchor) + PcntChannel (ChildHandle), watchpoints, glitch filter",
                "assigned_polyfills": [],
                "plan_header_note": "2 headers (486 LOC)",
            },
            {
                "domain": "rmt",
                "component": "idf_cpp_rmt",
                "namespace": "idf_cpp::rmt",
                "idf_requires": ["idf_cpp_core", "esp_driver_rmt"],
                "target_conditional_requires": [],
                "key_abstractions": "RmtTxChannel/RmtRxChannel (TypestateHandle), IsrCallback RX, ProtocolEncoder Polyfill #7 (constexpr OneWire/WS2812/DShot/IR combinator)",
                "assigned_polyfills": [
                    {
                        "id": "Polyfill #7",
                        "symbol": "idf_cpp::rmt::ProtocolEncoder",
                        "s0_strategy": "Zero-alloc constexpr RMT waveform combinator over esp_driver_rmt",
                        "s1_strategy": "Zero-alloc constexpr RMT waveform combinator over esp_driver_rmt",
                    }
                ],
                "plan_header_note": "6 headers (782 LOC)",
            },
            {
                "domain": "parlio",
                "component": "idf_cpp_parlio",
                "namespace": "idf_cpp::parlio",
                "idf_requires": ["idf_cpp_core", "esp_driver_i2s", "esp_lcd"],
                "target_conditional_requires": [],
                "key_abstractions": "ParallelTxStream Polyfill #3: portable byte-stream concept over I2S Parallel DMA (esp32/esp32s2) & LCD_CAM I80 (esp32s3; parlio HW S3+ extensible) [shared C07/C08]",
                "assigned_polyfills": [
                    {
                        "id": "Polyfill #3",
                        "symbol": "idf_cpp::parlio::ParallelTxStream",
                        "s0_strategy": "I2S Parallel DMA mode (esp32)",
                        "s1_strategy": "I2S Parallel DMA mode (esp32s2) / LCD_CAM I80 DMA (esp32s3); parlio HW S3+ extensible",
                    }
                ],
                "plan_header_note": "0 extra C headers (shared across C07/C08)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/peripherals/gptimer.rst",
            "docs/en/api-reference/peripherals/ledc.rst",
            "docs/en/api-reference/peripherals/mcpwm.rst",
            "docs/en/api-reference/peripherals/parlio/index.rst",
            "docs/en/api-reference/peripherals/parlio/parlio_tx.rst",
            "docs/en/api-reference/peripherals/pcnt.rst",
            "docs/en/api-reference/peripherals/rmt.rst",
        ],
        "api_guide_rst": [],
    },
    "C08": {
        "wave": "2D",
        "tier": 2,
        "title": "Audio (I2S), Display (LCD) & Parallel TX (Shared)",
        "components": [
            {
                "domain": "i2s",
                "component": "idf_cpp_i2s",
                "namespace": "idf_cpp::i2s",
                "idf_requires": ["idf_cpp_core", "esp_driver_i2s"],
                "target_conditional_requires": [],
                "key_abstractions": "I2sChannel (Std/Pdm/Tdm modes via TypestateHandle), full-duplex slot pairs, DMA callbacks",
                "assigned_polyfills": [],
                "plan_header_note": "6 headers (2,032 LOC)",
            },
            {
                "domain": "lcd",
                "component": "idf_cpp_lcd",
                "namespace": "idf_cpp::lcd",
                "idf_requires": ["idf_cpp_core", "esp_lcd"],
                "target_conditional_requires": ["RGB panel gated on SOC_LCD_RGB_SUPPORTED (esp32s3)"],
                "key_abstractions": "LcdPanelIo (Spi/I80/I2c, ParentAnchor), LcdPanel (ChildHandle, ST7789/SSD1306/RGB on S1 esp32s3; MIPI_DSI explicitly Deferred (S4))",
                "assigned_polyfills": [],
                "plan_header_note": "18 headers (2,100 LOC; esp_lcd_mipi_dsi.h explicitly Deferred S4)",
            },
            {
                "domain": "parlio",
                "component": "idf_cpp_parlio",
                "namespace": "idf_cpp::parlio",
                "idf_requires": ["idf_cpp_core", "esp_driver_i2s", "esp_lcd"],
                "target_conditional_requires": [],
                "key_abstractions": "ParallelTxStream Polyfill #3 (shared across C07/C08)",
                "assigned_polyfills": [
                    {
                        "id": "Polyfill #3",
                        "symbol": "idf_cpp::parlio::ParallelTxStream",
                        "s0_strategy": "I2S Parallel DMA mode (esp32)",
                        "s1_strategy": "I2S Parallel DMA mode (esp32s2) / LCD_CAM I80 DMA (esp32s3); parlio HW S3+ extensible",
                    }
                ],
                "plan_header_note": "0 extra C headers (shared across C07/C08)",
            },
        ],
        "api_reference_rst": [
            "docs/en/api-reference/peripherals/i2s.rst",
            "docs/en/api-reference/peripherals/lcd/i2c_lcd.rst",
            "docs/en/api-reference/peripherals/lcd/i80_lcd.rst",
            "docs/en/api-reference/peripherals/lcd/index.rst",
            "docs/en/api-reference/peripherals/lcd/parl_lcd.rst",
            "docs/en/api-reference/peripherals/lcd/rgb_lcd.rst",
            "docs/en/api-reference/peripherals/lcd/spi_lcd.rst",
        ],
        "api_guide_rst": [],
    },
    "C18": {
        "wave": "2D",
        "tier": 2,
        "title": "C++ Runtime, Linux Target, Unity/CMock Helpers & Legacy Driver Deprecation Ledger",
        "components": [
            {
                "domain": "test",
                "component": "idf_cpp_test",
                "namespace": "idf_cpp::cxx, idf_cpp::test",
                "idf_requires": ["idf_cpp_core", "cxx", "unity", "cmock"],
                "target_conditional_requires": [],
                "key_abstractions": "C++26 Unity helpers, cache/memory leak guards, esp_pthread/exception/RTTI assertions, driver legacy C deprecation ledger (components/driver/*, zero new wrappers; linux/* out-of-target ledger)",
                "assigned_polyfills": [],
                "plan_header_note": "39 headers (5,582 LOC: 12 legacy driver + 8 unity + 1 cmock + 18 linux/host-target headers)",
            },
        ],
        "api_reference_rst": [],
        "api_guide_rst": [
            "docs/en/api-guides/c.rst",
            "docs/en/api-guides/cplusplus.rst",
            "docs/en/api-guides/host-apps.rst",
            "docs/en/api-guides/inc/linux-host-requirements.rst",
            "docs/en/api-guides/unit-tests.rst",
        ],
    },
}


def assign_header_domain(chunk_id: str, rec: dict[str, Any]) -> tuple[str, str]:
    """Map an Assigned_Active_S1 header record to (domain, idf_cpp_<domain>)."""
    comp = rec["component"]
    path = rec["path"]
    if chunk_id == "C01_rem":
        if comp == "console":
            return "console", "idf_cpp_console"
        if comp in ("efuse", "hal"):
            return "efuse", "idf_cpp_efuse"
        return "sys", "idf_cpp_sys"
    if chunk_id == "C02A":
        return "rtos", "idf_cpp_rtos"
    if chunk_id == "C02B":
        if comp == "esp_event":
            return "event", "idf_cpp_event"
        if comp == "esp_timer":
            return "timer", "idf_cpp_timer"
        return "rtos", "idf_cpp_rtos"
    if chunk_id == "C03":
        if comp == "esp_driver_dma":
            return "dma", "idf_cpp_dma"
        return "mem", "idf_cpp_mem"
    if chunk_id == "C04":
        if comp in ("esp_pm", "esp_hw_support", "esp_coex"):
            return "pm", "idf_cpp_pm"
        if comp == "ulp":
            return "ulp", "idf_cpp_ulp"
        return "diag", "idf_cpp_diag"
    if chunk_id == "C05":
        if comp == "esp_driver_gpio":
            return "gpio", "idf_cpp_gpio"
        if comp == "esp_hal_gpio":
            if path.endswith("sdm_types.h"):
                return "analog", "idf_cpp_analog"
            return "gpio", "idf_cpp_gpio"
        if comp == "soc":
            if path.endswith("rtc_io_channel.h"):
                return "gpio", "idf_cpp_gpio"
            return "analog", "idf_cpp_analog"
        if comp in ("esp_adc", "esp_driver_dac", "esp_driver_sdm"):
            return "analog", "idf_cpp_analog"
        if comp == "esp_hal_ana_conv":
            if path.endswith("temperature_sensor_types.h"):
                return "sens", "idf_cpp_sens"
            return "analog", "idf_cpp_analog"
        return "sens", "idf_cpp_sens"
    if chunk_id == "C06":
        if comp in ("esp_driver_uart", "esp_hal_uart") or (comp == "soc" and path.endswith("uart_pins.h")):
            return "uart", "idf_cpp_uart"
        if comp in ("esp_driver_i2c", "esp_hal_i2c"):
            return "i2c", "idf_cpp_i2c"
        if comp in ("esp_driver_spi", "esp_hal_gpspi"):
            return "spi", "idf_cpp_spi"
        if comp in ("esp_driver_twai", "esp_hal_twai"):
            return "twai", "idf_cpp_twai"
        return "usb_serial", "idf_cpp_usb_serial"
    if chunk_id == "C07":
        if comp in ("esp_driver_gptimer", "esp_hal_timg"):
            return "gptimer", "idf_cpp_gptimer"
        if comp in ("esp_driver_ledc", "esp_hal_ledc", "esp_driver_mcpwm", "esp_hal_mcpwm"):
            return "pwm", "idf_cpp_pwm"
        if comp in ("esp_driver_pcnt", "esp_hal_pcnt"):
            return "pcnt", "idf_cpp_pcnt"
        return "rmt", "idf_cpp_rmt"
    if chunk_id == "C08":
        if comp in ("esp_driver_i2s", "esp_hal_i2s"):
            return "i2s", "idf_cpp_i2s"
        return "lcd", "idf_cpp_lcd"
    if chunk_id == "C18":
        return "test", "idf_cpp_test"
    raise ValueError(f"Unmapped header {path} in chunk {chunk_id}")


def is_core_header(rec: dict[str, Any]) -> bool:
    return rec["component"] in CORE_FULL_COMPONENTS or rec["path"] in CORE_EXACT_PATHS


def verify_rst_paths(idf_root: Path, paths: list[str]) -> list[str]:
    missing = [p for p in paths if not (idf_root / p).is_file()]
    if missing:
        raise FileNotFoundError(f"Missing ESP-IDF .rst path(s): {missing}")
    return paths


def collect_leg1_files(
    idf_root: Path,
    chunk_id: str,
    suites: list[dict[str, Any]],
    tcs_in_chunk: list[dict[str, Any]],
) -> dict[str, Any]:
    """
    Gather test_apps roots, subapps, .c/.cpp source files, pytest_*.py files,
    and .build-test-rules.yml paths for a chunk cleanly from the filesystem.
    """
    m_chunk = CHUNK_TO_MANIFEST_ID[chunk_id]

    if chunk_id == "C01_rem":
        suite_comps = sorted(
            s["component"] for s in suites if s["chunk_id"] == "C01" and s["component"] not in CORE_FULL_COMPONENTS
        )
    else:
        suite_comps = sorted({s["component"] for s in suites if s["chunk_id"] == m_chunk})
        # Also include cross-chunk source providers (esp_system for C02A, freertos for C02B)
        for tc in tcs_in_chunk:
            if tc["component"] not in suite_comps:
                suite_comps.append(tc["component"])
        suite_comps = sorted(set(suite_comps))

    test_apps_roots: set[str] = set()
    subapps: set[str] = set()
    source_files: set[str] = set()
    shared_harness_files: set[str] = set()
    pytest_files: set[str] = set()
    build_rules_files: set[str] = set()

    for comp in suite_comps:
        ta_dir = idf_root / "components" / comp / "test_apps"
        if not ta_dir.is_dir():
            continue
        test_apps_roots.add(f"components/{comp}/test_apps")

        all_srcs = sorted(p.relative_to(idf_root).as_posix() for p in ta_dir.rglob("*") if p.is_file() and p.suffix in (".c", ".cpp"))
        all_pys = sorted(p.relative_to(idf_root).as_posix() for p in ta_dir.rglob("pytest_*.py") if p.is_file())
        all_rules = sorted(p.relative_to(idf_root).as_posix() for p in ta_dir.rglob(".build-test-rules.yml") if p.is_file())

        if comp == "esp_system":
            if chunk_id == "C01_rem":
                for f in all_srcs:
                    if "test_ipc" in f:
                        continue
                    source_files.add(f)
                for s in suites:
                    if s["component"] == "esp_system":
                        subapps.update(s["subapps"])
                pytest_files.update(all_pys)
                build_rules_files.update(all_rules)
            elif chunk_id == "C02A":
                for f in all_srcs:
                    if "test_ipc" in f:
                        source_files.add(f)
                    elif f == "components/esp_system/test_apps/esp_system_unity_tests/main/test_app_main.c":
                        shared_harness_files.add(f)
                subapps.add("components/esp_system/test_apps/esp_system_unity_tests")
                pytest_files.add("components/esp_system/test_apps/esp_system_unity_tests/pytest_esp_system_unity_tests.py")
                build_rules_files.update(all_rules)
        elif comp == "freertos":
            c02b_markers = ("/event_groups/", "/stream_buffer/", "/timers/", "test_tasks_snapshot.c")
            if chunk_id == "C02A":
                for f in all_srcs:
                    if any(k in f for k in c02b_markers):
                        continue
                    source_files.add(f)
                for s in suites:
                    if s["component"] == "freertos":
                        subapps.update(s["subapps"])
                pytest_files.update(all_pys)
                build_rules_files.update(all_rules)
            elif chunk_id == "C02B":
                for f in all_srcs:
                    if any(k in f for k in c02b_markers):
                        source_files.add(f)
                    elif f in (
                        "components/freertos/test_apps/freertos/main/test_freertos_main.c",
                        "components/freertos/test_apps/freertos/kernel/freertos_test_utils.c",
                    ):
                        shared_harness_files.add(f)
                subapps.add("components/freertos/test_apps/freertos")
                pytest_files.add("components/freertos/test_apps/freertos/pytest_freertos.py")
                build_rules_files.update(all_rules)
        else:
            source_files.update(all_srcs)
            pytest_files.update(all_pys)
            build_rules_files.update(all_rules)
            for s in suites:
                if s["component"] == comp:
                    subapps.update(s["subapps"])

    return {
        "components_in_scope": suite_comps,
        "test_apps_roots": sorted(test_apps_roots),
        "subapps": sorted(subapps),
        "source_files": sorted(source_files),
        "shared_harness_files": sorted(shared_harness_files),
        "pytest_files": sorted(pytest_files),
        "build_test_rules_files": sorted(build_rules_files),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Prepare clean-room Phase 2 Leg-1 and Leg-2 JSON inputs.")
    parser.add_argument("--idf-path", type=Path, default=DEFAULT_IDF_PATH)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    idf_root = args.idf_path.resolve()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    header_manifest_path = WORKSPACE_ROOT / "docs" / "phase0" / "idf_v61_header_manifest.json"
    test_manifest_path = WORKSPACE_ROOT / "docs" / "phase0" / "idf_v61_test_manifest.json"
    layer_c_path = WORKSPACE_ROOT / "docs" / "phase0" / "layer_c_decisions.json"
    core_ledger_path = WORKSPACE_ROOT / "docs" / "phase1" / "C01_core_test_ledger.json"

    hm = json.loads(header_manifest_path.read_text(encoding="utf-8"))
    tm = json.loads(test_manifest_path.read_text(encoding="utf-8"))
    lc = json.loads(layer_c_path.read_text(encoding="utf-8"))
    core_ledger = json.loads(core_ledger_path.read_text(encoding="utf-8"))

    # Collect approved Layer C headers mapped to Phase 2 chunks
    layer_c_by_chunk: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in lc["headers"]:
        cls = row["classification"]
        tch = row["target_chunk"]
        if cls.startswith("Include-") and tch in CHUNK_TO_MANIFEST_ID.values():
            layer_c_by_chunk[tch].append(row)

    # Track global accounting assertions
    total_manifest_headers = 0
    total_manifest_loc = 0
    total_core_headers = 0
    total_core_loc = 0
    total_remaining_headers = 0
    total_remaining_loc = 0
    total_layer_c_included = 0
    total_layer_c_loc = 0

    total_active_s0 = 0
    total_active_s1 = 0
    total_s2_s4 = 0
    total_other_unity_manifest = 0
    total_other_unity_remaining = 0
    total_excluded_core_tcs = 0
    all_assigned_domains: set[str] = set()
    chunk_summaries: dict[str, Any] = {}

    for chunk_id in PHASE2_CHUNKS:
        m_id = CHUNK_TO_MANIFEST_ID[chunk_id]
        spec = CHUNK_SPECS[chunk_id]

        # ----------------------------------------------------------------------
        # 1. Leg-2 Surface JSON (ZERO test_apps/ paths)
        # ----------------------------------------------------------------------
        raw_chunk_hdrs = [
            h for h in hm["headers"] if h["bucket"] == "Assigned_Active_S1" and h["chunk_id"] == m_id
        ]
        if chunk_id == "C01_rem":
            core_hdrs = [h for h in raw_chunk_hdrs if is_core_header(h)]
            active_hdrs = [h for h in raw_chunk_hdrs if not is_core_header(h)]
        else:
            core_hdrs = []
            active_hdrs = raw_chunk_hdrs

        active_header_records: list[dict[str, Any]] = []
        domain_header_counts: Counter[str] = Counter()
        domain_loc_counts: Counter[str] = Counter()

        for h in sorted(active_hdrs, key=lambda x: x["path"]):
            domain, comp_pkg = assign_header_domain(chunk_id, h)
            domain_header_counts[domain] += 1
            domain_loc_counts[domain] += h["loc"]
            active_header_records.append(
                {
                    "path": h["path"],
                    "idf_component": h["component"],
                    "loc": h["loc"],
                    "size_bytes": h["size_bytes"],
                    "soc_tier": h["soc_tier"],
                    "in_doxyfile": h["in_doxyfile"],
                    "doxyfile_targets": h["doxyfile_targets"],
                    "target_domain": domain,
                    "target_component": comp_pkg,
                    "rationale": h["rationale"],
                }
            )

        lc_rows = layer_c_by_chunk.get(m_id, [])
        lc_records = [
            {
                "path": r["header_path"],
                "idf_component": r["component"],
                "loc": r["loc"],
                "classification": r["classification"],
                "s0_s1_relevance": r["s0_s1_relevance"],
                "target_domain": "rtos" if r["component"] == "pthread" else r["target_chunk"],
                "target_component": "idf_cpp_rtos" if r["component"] == "pthread" else "",
                "proposed_cpp_surface": r["proposed_cpp_surface"],
                "public_symbols_summary": r["public_symbols_summary"],
                "rationale": r["rationale"],
            }
            for r in sorted(lc_rows, key=lambda x: x["header_path"])
        ]

        # Enrich assigned components with exact per-domain header counts
        comp_entries = []
        for cspec in spec["components"]:
            dom = cspec["domain"]
            all_assigned_domains.add(dom)
            comp_entries.append(
                {
                    **cspec,
                    "active_header_count": domain_header_counts[dom],
                    "active_loc": domain_loc_counts[dom],
                    "layer_c_header_count": sum(1 for r in lc_records if r["target_domain"] == dom),
                    "layer_c_loc": sum(r["loc"] for r in lc_records if r["target_domain"] == dom),
                }
            )

        all_polyfills = [p for cspec in spec["components"] for p in cspec["assigned_polyfills"]]
        api_ref_rst = verify_rst_paths(idf_root, spec["api_reference_rst"])
        api_guide_rst = verify_rst_paths(idf_root, spec["api_guide_rst"])

        leg2_payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "chunk_id": chunk_id,
            "manifest_chunk_id": m_id,
            "wave": spec["wave"],
            "tier": spec["tier"],
            "title": spec["title"],
            "esp_idf_root": str(idf_root),
            "clean_room_boundary": "Leg-2 architect/completeness surface ONLY; blind test extraction paths are strictly excluded.",
            "header_accounting": {
                "manifest_chunk_headers": len(raw_chunk_hdrs),
                "manifest_chunk_loc": sum(h["loc"] for h in raw_chunk_hdrs),
                "already_in_core_headers": len(core_hdrs),
                "already_in_core_loc": sum(h["loc"] for h in core_hdrs),
                "remaining_active_s1_headers": len(active_header_records),
                "remaining_active_s1_loc": sum(h["loc"] for h in active_header_records),
                "layer_c_included_headers": len(lc_records),
                "layer_c_included_loc": sum(h["loc"] for h in lc_records),
            },
            "already_in_core": {
                "component": "idf_cpp_core",
                "count": len(core_hdrs),
                "loc": sum(h["loc"] for h in core_hdrs),
                "headers": [
                    {"path": h["path"], "idf_component": h["component"], "loc": h["loc"]}
                    for h in sorted(core_hdrs, key=lambda x: x["path"])
                ],
            }
            if core_hdrs
            else None,
            "assigned_components": comp_entries,
            "assigned_polyfills": all_polyfills,
            "esp_idf_rst_docs": {
                "api_reference": api_ref_rst,
                "api_guides": api_guide_rst,
            },
            "active_headers": active_header_records,
            "layer_c_headers": lc_records,
        }

        leg2_path = out_dir / f"{chunk_id}_leg2_surface.json"
        leg2_text = json.dumps(leg2_payload, indent=2)
        if "test_apps" in leg2_text:
            raise AssertionError(f"Clean-room violation: 'test_apps' leaked into {leg2_path}")
        leg2_path.write_text(leg2_text + "\n", encoding="utf-8")

        # ----------------------------------------------------------------------
        # 2. Leg-1 Tests JSON (ZERO components/idf_cpp* paths)
        # ----------------------------------------------------------------------
        raw_chunk_tcs = [t for t in tm["test_cases"] if t["chunk_id"] == m_id]
        raw_chunk_other = [o for o in tm["other_unity_macros_list"] if o["chunk_id"] == m_id]

        if chunk_id == "C01_rem":
            excluded_tcs = [t for t in raw_chunk_tcs if t["component"] in CORE_FULL_COMPONENTS]
            tcs_in_scope = [t for t in raw_chunk_tcs if t["component"] not in CORE_FULL_COMPONENTS]
            excluded_other = [o for o in raw_chunk_other if o["component"] in CORE_FULL_COMPONENTS]
            other_in_scope = [o for o in raw_chunk_other if o["component"] not in CORE_FULL_COMPONENTS]
            excluded_phase1_block = {
                "reference_ledger": "docs/phase1/C01_core_test_ledger.json",
                "components_covered": core_ledger["components_covered"],
                "excluded_literal_test_cases": len(excluded_tcs),
                "excluded_other_unity_macros": len(excluded_other),
                "excluded_non_unity_tests": len(core_ledger["non_unity_tests"]),
                "excluded_by_component": {
                    "esp_common": {
                        "literal_test_cases": sum(1 for t in excluded_tcs if t["component"] == "esp_common"),
                        "multi_stage_macros": sum(1 for o in excluded_other if o["component"] == "esp_common"),
                        "non_unity_tests": len(core_ledger["non_unity_tests"]),
                    },
                    "log": {
                        "literal_test_cases": sum(1 for t in excluded_tcs if t["component"] == "log"),
                        "multi_stage_macros": sum(1 for o in excluded_other if o["component"] == "log"),
                    },
                },
                "excluded_test_case_names": [
                    {"component": t["component"], "file": t["file"], "line": t["line"], "name": t["name"]}
                    for t in sorted(excluded_tcs, key=lambda x: (x["file"], x["line"]))
                ],
            }
        else:
            excluded_tcs = []
            tcs_in_scope = raw_chunk_tcs
            excluded_other = []
            other_in_scope = raw_chunk_other
            excluded_phase1_block = None

        compat_cnt = Counter(t["compatibility"] for t in tcs_in_scope)
        s0_cnt = compat_cnt.get("S0-compatible", 0)
        s1_cnt = compat_cnt.get("S1-only", 0)
        s2_s4_cnt = compat_cnt.get("S2-S4-deferred", 0)
        active_s0_s1_cnt = s0_cnt + s1_cnt
        assigned_s0_cnt = sum(
            1 for t in tcs_in_scope if t["bucket"] == "Assigned_Active_S1" and t["compatibility"] == "S0-compatible"
        )
        layer_c_s0_cnt = sum(
            1 for t in tcs_in_scope if t["bucket"] == "LayerC_Pending_Gate" and t["compatibility"] == "S0-compatible"
        )
        other_by_macro = dict(sorted(Counter(o["macro"] for o in other_in_scope).items()))
        other_manifest_by_macro = dict(sorted(Counter(o["macro"] for o in raw_chunk_other).items()))

        file_info = collect_leg1_files(idf_root, chunk_id, tm["suites"], tcs_in_scope)
        macro_exp_tests = (
            {
                "TEST_EXCLUSION": tm["summary"]["other_unity_macros"].get("MACRO_EXP_TEST_EXCLUSION", 0),
                "TEST_RACE_OPERATION": tm["summary"]["other_unity_macros"].get("MACRO_EXP_TEST_RACE_OPERATION", 0),
                "TEST_RACE_OPERATION_LONG_DOUBLE": tm["summary"]["other_unity_macros"].get(
                    "MACRO_EXP_TEST_RACE_OPERATION_LONG_DOUBLE", 0
                ),
            }
            if chunk_id == "C18"
            else {}
        )

        leg1_payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "chunk_id": chunk_id,
            "manifest_chunk_id": m_id,
            "wave": spec["wave"],
            "esp_idf_root": str(idf_root),
            "clean_room_boundary": "Leg-1 blind test extraction input ONLY; C++ library component paths are strictly excluded.",
            "components": file_info["components_in_scope"],
            "test_apps_roots": file_info["test_apps_roots"],
            "subapps": file_info["subapps"],
            "source_files": file_info["source_files"],
            "shared_harness_files": file_info["shared_harness_files"],
            "pytest_files": file_info["pytest_files"],
            "build_test_rules_files": file_info["build_test_rules_files"],
            "expected_counts": {
                "active_s0_s1_test_cases": active_s0_s1_cnt,
                "s0_compatible": s0_cnt,
                "s1_only": s1_cnt,
                "s2_s4_deferred": s2_s4_cnt,
                "total_test_cases_in_scope": len(tcs_in_scope),
                "assigned_active_s1_s0_compatible": assigned_s0_cnt,
                "layer_c_s0_compatible": layer_c_s0_cnt,
                "other_unity_macros_in_scope": len(other_in_scope),
                "other_unity_macros_manifest_total": len(raw_chunk_other),
                "other_unity_macros_by_kind": other_by_macro,
                "other_unity_macros_manifest_by_kind": other_manifest_by_macro,
                "macro_expansion_tests": macro_exp_tests,
            },
            "excluded_already_in_phase1": excluded_phase1_block,
            "test_cases": sorted(tcs_in_scope, key=lambda x: (x["file"], x["line"])),
            "other_unity_macros": sorted(other_in_scope, key=lambda x: (x["file"], x["line"])),
        }

        leg1_path = out_dir / f"{chunk_id}_leg1_tests.json"
        leg1_text = json.dumps(leg1_payload, indent=2)
        if "idf_cpp" in leg1_text:
            raise AssertionError(f"Clean-room violation: 'idf_cpp' leaked into {leg1_path}")
        leg1_path.write_text(leg1_text + "\n", encoding="utf-8")

        # Update totals
        total_manifest_headers += len(raw_chunk_hdrs)
        total_manifest_loc += sum(h["loc"] for h in raw_chunk_hdrs)
        total_core_headers += len(core_hdrs)
        total_core_loc += sum(h["loc"] for h in core_hdrs)
        total_remaining_headers += len(active_header_records)
        total_remaining_loc += sum(h["loc"] for h in active_header_records)
        total_layer_c_included += len(lc_records)
        total_layer_c_loc += sum(h["loc"] for h in lc_records)

        total_active_s0 += s0_cnt
        total_active_s1 += s1_cnt
        total_s2_s4 += s2_s4_cnt
        total_other_unity_manifest += len(raw_chunk_other)
        total_other_unity_remaining += len(other_in_scope)
        total_excluded_core_tcs += len(excluded_tcs)

        chunk_summaries[chunk_id] = {
            "wave": spec["wave"],
            "tier": spec["tier"],
            "domains": [c["domain"] for c in spec["components"]],
            "headers_manifest": len(raw_chunk_hdrs),
            "headers_core_excluded": len(core_hdrs),
            "headers_remaining_s1": len(active_header_records),
            "loc_remaining_s1": sum(h["loc"] for h in active_header_records),
            "layer_c_included_headers": len(lc_records),
            "layer_c_included_loc": sum(h["loc"] for h in lc_records),
            "tests_active_s0_s1": active_s0_s1_cnt,
            "tests_s0_compatible": s0_cnt,
            "tests_s1_only": s1_cnt,
            "tests_s2_s4_deferred": s2_s4_cnt,
            "tests_excluded_phase1": len(excluded_tcs),
            "other_unity_macros_in_scope": len(other_in_scope),
            "other_unity_macros_manifest_total": len(raw_chunk_other),
        }

    # Exact Phase 2 accounting assertions against 09_PHASE_2_EXECUTION_PLAN.md
    assert total_manifest_headers == 309, f"Expected 309 chunk headers, got {total_manifest_headers}"
    assert total_manifest_loc == 62654, f"Expected 62654 chunk LOC, got {total_manifest_loc}"
    assert total_core_headers == 26, f"Expected 26 core headers in C01, got {total_core_headers}"
    assert total_remaining_headers == 283, f"Expected 283 remaining S1 headers, got {total_remaining_headers}"
    assert total_layer_c_included == 1, f"Expected 1 Layer C header (esp_pthread.h), got {total_layer_c_included}"
    assert total_layer_c_loc == 95, f"Expected 95 LOC for esp_pthread.h, got {total_layer_c_loc}"
    assert len(all_assigned_domains) == 27, f"Expected 27 domains, got {len(all_assigned_domains)}: {sorted(all_assigned_domains)}"

    assert total_excluded_core_tcs == 9, f"Expected 9 core esp_common+log TEST_CASEs excluded, got {total_excluded_core_tcs}"
    assert total_active_s0 == 1109, f"Expected 1109 remaining S0-compatible TEST_CASEs, got {total_active_s0}"
    assert total_active_s1 == 89, f"Expected 89 remaining S1-only TEST_CASEs, got {total_active_s1}"
    assert (total_active_s0 + total_active_s1) == 1198, f"Expected 1198 active S0+S1 TEST_CASEs, got {total_active_s0 + total_active_s1}"
    assert total_s2_s4 == 75, f"Expected 75 S2-S4-deferred TEST_CASEs, got {total_s2_s4}"
    assert total_other_unity_manifest == 162, f"Expected 162 manifest other_unity_macros, got {total_other_unity_manifest}"
    assert total_other_unity_remaining == 161, f"Expected 161 remaining other_unity_macros (excl. TC-02), got {total_other_unity_remaining}"

    summary_payload = {
        "schema_version": "1.0.0",
        "reference_plan": "docs/planning/09_PHASE_2_EXECUTION_PLAN.md",
        "chunks_count": len(PHASE2_CHUNKS),
        "unique_domains_count": len(all_assigned_domains),
        "unique_domains": sorted(all_assigned_domains),
        "headers": {
            "manifest_chunk_headers": total_manifest_headers,
            "manifest_chunk_loc": total_manifest_loc,
            "already_in_idf_cpp_core": total_core_headers,
            "already_in_idf_cpp_core_loc": total_core_loc,
            "remaining_first_party_s1_headers": total_remaining_headers,
            "remaining_first_party_s1_loc": total_remaining_loc,
            "layer_c_included_headers": total_layer_c_included,
            "layer_c_included_loc": total_layer_c_loc,
            "total_phase2_non_core_headers_including_layer_c": total_remaining_headers + total_layer_c_included,
        },
        "tests": {
            "excluded_already_in_phase1_literal_test_cases": total_excluded_core_tcs,
            "remaining_active_s0_s1_test_cases": total_active_s0 + total_active_s1,
            "remaining_s0_compatible": total_active_s0,
            "remaining_s1_only": total_active_s1,
            "remaining_s2_s4_deferred": total_s2_s4,
            "other_unity_fixture_or_multi_manifest_total": total_other_unity_manifest,
            "other_unity_fixture_or_multi_remaining": total_other_unity_remaining,
            "reconciliation_notes": [
                "Remaining active S0+S1 TEST_CASEs = 1,198 (1,109 S0-compatible + 89 S1-only), comprising 957 Assigned_Active_S1 S0-compatible (after subtracting Phase 1's 3 esp_common + 6 log literal TEST_CASEs) + 152 LayerC_Pending_Gate S0-compatible (93 pthread in C02B + 59 esp_libc in C18) + 89 Assigned_Active_S1 S1-only.",
                "other_unity_fixture_or_multi_macros sums to 162 across the 10 Phase 0 manifest chunks (31 C01 + 1 C02A + 0 C02B + 0 C03 + 64 C04 + 3 C05 + 46 C06 + 2 C07 + 7 C08 + 8 C18), of which 1 (esp_common TEST_CASE_MULTIPLE_STAGES = TC-02 in C01_core_test_ledger.json) was already covered in Phase 1, leaving 161 remaining.",
                "C05 40 headers (5,318 LOC) partition cleanly into gpio (11, 1,804 LOC), analog (23, 2,164 LOC), and sens (6, 1,350 LOC) with 0 orphans (reconciling the hand-summarized 13+19+5 sub-row counts in 09_PHASE_2_EXECUTION_PLAN.md).",
                "C07 pwm sums to 2,447 LOC (775+194+1351+127) vs 2,446 in 09_PHASE_2_EXECUTION_PLAN.md summary table; C07 total remains 4,078 LOC exact.",
            ],
        },
        "per_chunk": chunk_summaries,
        "assertions_passed": True,
    }

    summary_path = out_dir / "phase2_accounting_summary.json"
    summary_path.write_text(json.dumps(summary_payload, indent=2) + "\n", encoding="utf-8")

    print(f"[OK] Generated {len(PHASE2_CHUNKS) * 2} clean-room JSON files + phase2_accounting_summary.json in {out_dir}")
    print(
        f"  Headers : {total_manifest_headers} chunk ({total_manifest_loc} LOC) = "
        f"{total_remaining_headers} new ({total_remaining_loc} LOC) + {total_core_headers} core ({total_core_loc} LOC) "
        f"+ {total_layer_c_included} Layer C esp_pthread.h ({total_layer_c_loc} LOC)"
    )
    print(
        f"  Domains : {len(all_assigned_domains)} components across {len(PHASE2_CHUNKS)} chunks"
    )
    print(
        f"  Tests   : {total_active_s0 + total_active_s1} remaining active S0+S1 "
        f"({total_active_s0} S0 + {total_active_s1} S1), {total_s2_s4} S2-S4-deferred, "
        f"{total_other_unity_manifest} multi/fixture manifest ({total_other_unity_remaining} remaining excl. TC-02), "
        f"{total_excluded_core_tcs} Phase 1 core TEST_CASEs excluded"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
