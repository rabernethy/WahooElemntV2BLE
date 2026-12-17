# WahooElemntV2BLE
Wahoo ELEMNT v2 wireless unauthenticated file transfer PoC and presentation from my presentation "Bits and Bikes: Reverse Engineering Bike Computers" presented @ BSidesPhilly 2026. Attack vector downgraded from Local (purely BLE) to Physical (requires pressing "Forget Device" and rePairing to continue with ADB or file listing/reading/writing) with firmware release **WA22-18010** via the implementation of bonding. If you own a Wahoo v2 device, please ensure the firmware is updated.

## A Statement from Wahoo Fitness:

Wahoo takes the security of our products and our riders' data seriously. We thank Russell Abernethy for identifying and responsibly reporting this issue affecting the ELEMNT BOLT v2 and related Gen 2 devices, and for working with us through a coordinated disclosure process.We have confirmed the finding and developed a firmware update that addresses it. We encourage all riders to keep their ELEMNT devices updated to the latest firmware. We value the work of the security research community and welcome reports that help us protect our riders.

Mark Jones - Head of Information Security, Wahoo Fitness
