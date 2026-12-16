# Hardware Capture Guide

## 1. Windows USB Devices (`USBPcap`)
1. Install Wireshark with the **USBPcap** component enabled.
2. Start capturing on the USB root hub connected to your target device.
3. Perform clean sweeps in the vendor app (e.g. Brightness `0% -> 25% -> 50% -> 75% -> 100%`, Colors `Red -> Green -> Blue`, Power `Off -> On`).
4. Save as classic `.pcap` and run:
   ```bash
   liberatehw infer capture.pcap --device-id <usb_device_number> --out device.hwspec
   ```

## 2. Linux USB Devices (`usbmon`)
```bash
sudo modprobe usbmon
sudo tcpdump -i usbmon1 -w capture.pcap
liberatehw infer capture.pcap --out device.hwspec
```

## 3. Bluetooth LE Devices via Android (`btsnoop_hci.log`)
1. On Android: **Settings -> Developer Options -> Enable Bluetooth HCI snoop log**.
2. Toggle Bluetooth off and on, then operate your BLE device in its vendor app.
3. Connect the phone over USB with ADB enabled and run:
   ```bash
   liberatehw pull-android-ble --out btsnoop_hci.log
   liberatehw infer btsnoop_hci.log --out device.hwspec
   ```

## 4. Direct Browser WebUSB / WebBluetooth
Launch `liberatehw ui` and open `http://127.0.0.1:7878` in Chrome or Edge to inspect connected BLE GATT and USB peripherals directly from the **Capture & Discover** screen.
