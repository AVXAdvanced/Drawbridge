# Release checksums

The SHA256 checksum of every file attached to a [release](https://github.com/bridgepatcher/BridgePatcher/releases),
recorded automatically by a GitHub Actions workflow when the file is uploaded.

Checksums are only ever **added** to this file, never changed or removed. If a file on a
release is replaced later, its first checksum stays here and the new one is added below
it with a warning. The file's git history shows when each checksum was recorded, which a
replaced file can't change. `SHA256SUMS` on a release, in comparison, is regenerated
whenever the release's files change.

## How to check a download

On macOS, in Terminal:

```sh
shasum -a 256 ~/Downloads/<file>
```

The output must match the checksum listed below for that release and file. If it
doesn't, or if the file is marked as changed below and you didn't expect that, don't
open it and [report it](https://github.com/bridgepatcher/BridgePatcher/security/advisories/new).

To check every file of a release at once, copy its lines into a file named `sums.txt`
next to the downloads and run `shasum -a 256 -c sums.txt`.

<!-- releases (newest first) -->

<!-- release: 4.0.0.2000006 -->
## 4.0.0.2000006

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000006) · published 2026-12-07

Recorded 2026-12-07 22:34 EET (UTC+2):

```
66d7f97d05f806ea109d14c444314584463593a9db019bfee21de17a26aa92cb  AutoPkg-Assets.pkg
47f23817935287fe1f973405c4c2978530566bab03eceac45310c5d7d28c60d4  BridgePatcher-Uninstaller.pkg
9fa74e722b28bad654045d564f50ed027080202de9b00e867bce767506f6fb3b  BridgePatcher.pkg
e88e7304832ac59272e12cce55e148fce9f9496835235cab0c9d3aba341ef9ce  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.9 -->
## 4.0.0.2000005.9

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.9) · published 2026-12-07

Recorded 2026-12-07 21:13 EET (UTC+2):

```
200a00edac525a292551f07427c1d875117b3155e42eec2bcea80900ccf93aec  AutoPkg-Assets.pkg
6e240faf382c3aa3ac19f63c2e7b7bf3345f864bf234c900903388b1dc08c2c4  BridgePatcher-Uninstaller.pkg
aca0a9e40dde0159e70a20b34ad8ed3b18fe793886c4c84b7f851bafe8ec78e5  BridgePatcher.pkg
49563457a446e8e752e4f3747095bcfcebc45498202fdb2ee17a47c2151ac31f  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.8 -->
## 4.0.0.2000005.8

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.8) · published 2026-12-07

Recorded 2026-12-07 16:31 EET (UTC+2):

```
4c4a656098913b95c286ccc8b9eb0bf35df1d79f0f1afb75630f08a451ac9838  AutoPkg-Assets.pkg
32dd82c1b47a3e60e43eab84b8f73cbe12002ba324146cbc011fe353cdb1c440  BridgePatcher-Uninstaller.pkg
d599527cfae93ff5a9010c8e7b9f38f8a8cb70950715850b5069752034fb4f4a  BridgePatcher.pkg
60d1478c85159f3b870f3026310a0ab51ce11707884fe683626ea7a8f69ee3c4  BridgePatcher.pkg.sigstore.json
```

> [!WARNING]
> Changed after its checksum was first recorded, recorded 2026-12-07 21:51 EET (UTC+2). The first checksum of each file is the one listed above.

```
013a61ceb593d378640930716b72b417439e8ddd4c9393181dc24baeb80a7218  AutoPkg-Assets.pkg
3dd7954807ff7b1f22e2c58d06c7629677b8c2f7d72152256ff7ada4770723e9  BridgePatcher-Uninstaller.pkg
97ecddc68e8999ce3185f6413b9e64dbaedf160ff90e3ec6a65b210d54bddea6  BridgePatcher.pkg
622494c64b75d649dba3c2764522e204a7df4e695fc8119583a718b4196bfd20  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.7 -->
## 4.0.0.2000005.7

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.7) · published 2026-12-07

Recorded 2026-12-07 15:52 EET (UTC+2):

```
d194060c4b6378f1952a2398eb3f487106ba186e76271cb7434cfdabcfdc77f1  AutoPkg-Assets.pkg
8d265482eabe9baa508ecd898a9fc62947751590016a95a75fdc62e9551b5294  BridgePatcher-Uninstaller.pkg
4cd0437a3deb4740951d7d224878488cac6b82ae365b720905b748e4b888838e  BridgePatcher.pkg
4ff881e452085dfa92807f1576a06e33c1cc0786cab162e4d5dc599a1f3f9c99  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.6 -->
## 4.0.0.2000005.6

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.6) · published 2026-12-06

Recorded 2026-12-06 18:07 EET (UTC+2):

```
d1597766c69b3f680d630c230b97a1bc14225ccf3143e86e1325f79f7de1b700  AutoPkg-Assets.pkg
3e3d57cb214c4620b8656abbcd9c209ac00b5f309420ad5ba610aa2bcecb8f47  BridgePatcher-Uninstaller.pkg
65531328faa4c2165e0906f9e78cf9704bd49fcce21d564996fff53fc4f536ef  BridgePatcher.pkg
2f4e34176e46955a85bab7d97f3a647f00746c7929e534f088e22145cd7304fe  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.5 -->
## 4.0.0.2000005.5

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.5) · published 2026-12-05

Recorded 2026-12-05 15:14 EET (UTC+2):

```
6414d41f0af12b4b2318d4197a4779bc9f3c4e0ff50ea083244c9bb66aa8f80f  AutoPkg-Assets.pkg
030de504045a47cf27555d43699f58b6eb4b3238ab4be00393c66315e0452012  BridgePatcher-Uninstaller.pkg
b978cea15940c7c5073d8c5547d31ca14ed969ece2e8f81133526079eaf65462  BridgePatcher.pkg
22a258d2258ebca96ae255d54644c5d40c261f0ca17cf373cea836136e05e8d1  BridgePatcher.pkg.sigstore.json
```

<!-- release: 4.0.0.2000005.4 -->
## 4.0.0.2000005.4

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.4) · published 2026-12-05

Recorded 2026-12-05 00:58 EET (UTC+2):

```
d123ee07735c8fb3dd695f17e2e17540f417d48d2116a26bfdc2fcccffe12c16  AutoPkg-Assets.pkg
704c9736d38a8c00eec422ebd83b755af349d09fa32a05b8b54059a6c5e71d8f  BridgePatcher-Uninstaller.pkg
124628c1304cf37543dd55a22e24362fc3d9fb8dffc2cc69ec6bfdd77c8f92a2  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005.3 -->
## 4.0.0.2000005.3

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.3) · published 2026-12-04

Recorded 2026-12-04 00:32 EET (UTC+2):

```
f3e2da37bc6737c61b0f4aadecd871b87a54d625125dd24179792d659183841a  AutoPkg-Assets.pkg
211224a6f4f69c189d577e6c5e00c97ca303853232d1fdc665431a25fbfe671a  BridgePatcher-Uninstaller.pkg
e2088e252a9cc985f138b932e09c2aabcf7201b7cb8ac0e3f0b5de77d767d59c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005.2 -->
## 4.0.0.2000005.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.2) · published 2026-12-03

Recorded 2026-12-03 05:19 EET (UTC+2):

```
67949ed8883633253919db603deb65e7ee4b8fcd518574686894cfaaa49fb696  AutoPkg-Assets.pkg
91206bef1c320d235e17f02990c8bb6c96d9dfceb37e6c663d603298b571b3d9  BridgePatcher-Uninstaller.pkg
dc077ddc1d1565d8a174763fae7bcc3e700faac945c7546f8b831523cf1e0f89  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005.1 -->
## 4.0.0.2000005.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005.1) · published 2026-12-02

Recorded 2026-12-02 21:25 EET (UTC+2):

```
7f3233c1c59a093f71b38da06ee10092f19f6a70e0616f98e169a68492f3e7ae  AutoPkg-Assets.pkg
4191b8fe01f9b3928d727cd89d74fb61bcb5de08e2e94e88ad706addc32d33f9  BridgePatcher-Uninstaller.pkg
75ec34bb1e5d3e7edda4b1314400a3acb74adb92468cc1ad1676384b53e215ca  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000005 -->
## 4.0.0.2000005

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000005) · published 2026-12-01

Recorded 2026-12-01 23:17 EET (UTC+2):

```
f43e40cf1d11d3d0bc3c53e6384493b73e9b4b6b258314f31e25678335ad8bba  AutoPkg-Assets.pkg
2a7ce0cd54ba687a1a97340c75fba956851c9d35f3444fcc33ec0e45e5280b8b  BridgePatcher-Uninstaller.pkg
3a7a56b193db0d7a7a886828e4dc0c0a6c839736794d9b77072c1d40f956ad2c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.9 -->
## 4.0.0.2000004.9

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.9) · published 2026-12-01

Recorded 2026-12-01 18:47 EET (UTC+2):

```
30a6a39a351225f68647921cc1eb49866af0d793aa37d52918eef8b8c6cd0db7  AutoPkg-Assets.pkg
dc063e66b87f8fa3a684a725cb78095fd83c27bb7aa189432f69671b7a4648b0  BridgePatcher-Uninstaller.pkg
f27a0068ac92f719c8bb7d58ad215293f6900ebb4e458a2a7d64a79629ecfaeb  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.8 -->
## 4.0.0.2000004.8

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.8) · published 2026-11-30

Recorded 2026-11-30 19:15 EET (UTC+2):

```
ddb56ed7fb1fd507a8a742b37db3844136d6e833f8e8929d88002589ff790e8a  AutoPkg-Assets.pkg
994610270cea9db846a0e6f5852c81057130c61875e2554e25223c28fd3f19d6  BridgePatcher-Uninstaller.pkg
3ccbb54da8559a1f1df418db25aecc9aac4de9758384fb1c3b4af7b67dad883a  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.7 -->
## 4.0.0.2000004.7

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.7) · published 2026-11-29

Recorded 2026-11-29 21:02 EET (UTC+2):

```
25c251b1a963a7bf2c3c444ee82e5774e49d5af46d88b42d62e10ecabf44c52f  AutoPkg-Assets.pkg
0009d7b53ad1f033a99a3950a4b49aef1bad8e3ae2500690ab4235d73b860aaa  BridgePatcher-Uninstaller.pkg
a8a500fb2689069a62f619e23c0496dffc2dac3c8f9c1a4ac06cffa891852b50  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.12 -->
## 4.0.0.2000004.6.0.0.12 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.12) · published 2026-11-29

Recorded 2026-11-29 19:22 EET (UTC+2):

```
db672072e9f7124de4f6664a5d2c97c0a894db8d1060a765bbafeda66f28c344  AutoPkg-Assets.pkg
1b49eb64bee0de44b99ce32b0c7503c2367d1d4e714ae6de42ee4f9238f6372d  BridgePatcher-Uninstaller.pkg
2495283d7963a5d2e8a29c792625675c51497169983ec09f175ed0551aa8aae9  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.11 -->
## 4.0.0.2000004.6.0.0.11 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.11) · published 2026-11-29

Recorded 2026-11-29 16:23 EET (UTC+2):

```
ad8d096aaedf356f299d04c92d524a6bdc0f6fcae009314c72f5b0241f84cc3d  AutoPkg-Assets.pkg
cc6de961912384813fe981239b042cca76607701ea16d7faeea5738009791b43  BridgePatcher-Uninstaller.pkg
293be2cc00b4f5b6787f415b50de4a4a21e6192edee389e1247ac7a4e7afa604  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.5.2 -->
## 4.0.0.2000004.5.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.5.2) · published 2026-11-29

Recorded 2026-11-29 15:54 EET (UTC+2):

```
45178c325ea791b52dd99a173d5e20921e83815ebf1e9c8cd9f0f19b14a1c363  AutoPkg-Assets.pkg
12e4fd7ecf0aba14ffb97e5ab30bacf605952b4f508018f06c18ba67ba9ee87a  BridgePatcher-Uninstaller.pkg
ead59da055ff084d7ac8dd7687e8b93edbb0fcb346a1b4131898d984c67a9cd2  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.10 -->
## 4.0.0.2000004.6.0.0.10 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.10) · published 2026-11-29

Recorded 2026-11-29 13:57 EET (UTC+2):

```
2a3d8f349849065978dad7ee80fa680c9e31ee79f532aa4854225ad26f44bfda  AutoPkg-Assets.pkg
93647c659d0598ff780d50f22e83c80c04b8cda180471d306dc4abd143fa1d44  BridgePatcher-Uninstaller.pkg
5724bc17e2467313a7654824e72045a09073c12207f0358849b313033dfa2407  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.9 -->
## 4.0.0.2000004.6.0.0.9 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.9) · published 2026-11-29

Recorded 2026-11-29 01:23 EET (UTC+2):

```
434f0fa1cee3f4c181439f73653171a94cb8b84b88140ce6764aa5eaf86fd915  AutoPkg-Assets.pkg
71a8c3f5281cd885f7f4ed97b2c78a331c8bc60c9bb9931fc4c8650c5daa28f0  BridgePatcher-Uninstaller.pkg
a923a3b7709f220f76791ac8b3cb2e6a038432e7ad9c00d13334446cab22fe25  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.8 -->
## 4.0.0.2000004.6.0.0.8 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.8) · published 2026-11-29

Recorded 2026-11-29 00:58 EET (UTC+2):

```
6667dc14cc03913c8e6c404422672297b87a1124455d48279ac077daf6e04ed8  AutoPkg-Assets.pkg
9b8fad7c04523717224449ca66e8273d4a0ac5e26a13f71fc3e548259148db21  BridgePatcher-Uninstaller.pkg
92cdd07677d4baeacf3a4c0407b191c6e164960de4a34395ce75037fac327f49  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.5.1 -->
## 4.0.0.2000004.5.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.5.1) · published 2026-11-29

Recorded 2026-11-29 00:44 EET (UTC+2):

```
7b271bfb12119f063596373f5ba13ce88116e86659f12e0337a17657bc78e57e  AutoPkg-Assets.pkg
293c7d9c057bd7b52aba1f7cd9ca0baf45cd343229e9af35587b96d017e6082c  BridgePatcher-Uninstaller.pkg
297de19329a6da2e712cfd4add3e119ddd854742b6612dfe710d833160115e86  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.7 -->
## 4.0.0.2000004.6.0.0.7 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.7) · published 2026-11-28

Recorded 2026-11-28 12:35 EET (UTC+2):

```
36936d5c96edf7f531914fa02c8b1f11f5f15df702762af674ff5e97cc1e8e8f  AutoPkg-Assets.pkg
02c36a569701f275d444367ad436234cc45a482fde4954d0bb2219e623633a9e  BridgePatcher-Uninstaller.pkg
5516ad8aec9f736ae06c5dc1572bf7982a7881f82a14d11857acd92949ab099d  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.6 -->
## 4.0.0.2000004.6.0.0.6 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.6) · published 2026-11-28

Recorded 2026-11-28 02:54 EET (UTC+2):

```
8d7e2aa3e5241b8f764bf170dad12d8f8ff6f42fe29c5a511f99e88b3f29d09f  AutoPkg-Assets.pkg
73fc181af0ee8538dd835d63d18a0fb8aeb6d629b27c2fbe8a23bf081dbd4e8d  BridgePatcher-Uninstaller.pkg
de4519367fc43d783150fc07d864730a39c1a8dd44b0ece9f2be6eaf3ad126e4  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.5 -->
## 4.0.0.2000004.6.0.0.5 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.5) · published 2026-11-28

Recorded 2026-11-28 02:34 EET (UTC+2):

```
c21b340264f5b4aa01a35a182a9d28f122f3ebc05d90681f3d2704426464d980  AutoPkg-Assets.pkg
26c48b7a709061f540d082eceb054564908286eb9ba074b7dadba718380bcd3e  BridgePatcher-Uninstaller.pkg
834d220954c1c62153e872d341f095acad585bed6f4b51dd0337b16b623d6cac  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.4 -->
## 4.0.0.2000004.6.0.0.4 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.4) · published 2026-11-28

Recorded 2026-11-28 02:11 EET (UTC+2):

```
bb17a1a676f35d6d40553f2e5541333503daffb973a89af74f5bbbc44328143f  AutoPkg-Assets.pkg
5fff3f141347939e4dbddfbebfdbde4de79ab5dd0b7b64b4da2b08f52e6fdfba  BridgePatcher-Uninstaller.pkg
352c4ed10bd76394edc9a47ea6920cb35d058ba4940df336f3f5e9972de532c8  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.3 -->
## 4.0.0.2000004.6.0.0.3 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.3) · published 2026-11-28

Recorded 2026-11-28 01:31 EET (UTC+2):

```
cf739612b3b9154a17d89f5e21f15568986a4863a5eb238a832ea1d2ff306796  AutoPkg-Assets.pkg
145f0b76f8b92b8562e2762fa441b1d78d00cc1e95b5d317846f47af8426c52d  BridgePatcher-Uninstaller.pkg
b0039da5f2b5a944b660e6506b1f0c4706c9c1bacb9cb763732cb03a74ad4a75  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.2 -->
## 4.0.0.2000004.6.0.0.2 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.2) · published 2026-11-28

Recorded 2026-11-28 00:25 EET (UTC+2):

```
9510c7bc56f654e6fd4981ebbb810898b75a2e785ee979252f7c5f1bc22d3982  AutoPkg-Assets.pkg
eaf5919f1c1082f4e770e7bda1029c8c1aa28139ac2adb53f17e19133ad0cebe  BridgePatcher-Uninstaller.pkg
70d416010827ae65040100fc10dc4ab53ed9516e5924763bbf960d441f5cfd7f  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.6.0.0.1 -->
## 4.0.0.2000004.6.0.0.1 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.6.0.0.1) · published 2026-11-27

Recorded 2026-11-27 14:59 EET (UTC+2):

```
6bc1d9706dbb5f38c478898d9e6143db8fdbda2fe3ff4abc44fbfaff1b2e8cf9  AutoPkg-Assets.pkg
85ec01f1dff53345334bdc0a36ce65c84d875dda066eac19316bd4e67f677427  BridgePatcher-Uninstaller.pkg
4c5ba16f32c82ce89e01a854fcafdc0dcedf2c8e22d3726469f56f98f6721db4  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.5 -->
## 4.0.0.2000004.5

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.5) · published 2026-11-26

Recorded 2026-11-27 00:07 EET (UTC+2):

```
0b8aa7213e8d79258cb19951fe0b7b22e7d9946ab4bbdbdd9cd7f6fcac743704  AutoPkg-Assets.pkg
e2fbb1839af89377dab9311c430bafc6121c731b8c69323a9c9fe9d34bc800e6  BridgePatcher-Uninstaller.pkg
c9c05bc27b638e710d34ab7a0ab42f3ff1f222e203df7abb9ad7d50f63b689ec  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.4 -->
## 4.0.0.2000004.4

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.4) · published 2026-11-26

Recorded 2026-11-26 14:58 EET (UTC+2):

```
3e65660c9cfd3fc4423311514098a2f90a5bee1f08452db5b115a8339fef13e8  AutoPkg-Assets.pkg
f7337a369fa189e5ef1a129cb8b975d4744a497677c400ec5028307ca2175f89  BridgePatcher-Uninstaller.pkg
8327f6945dfc6e3c9825048f1670d67485d4f7ff0e160777e6f35995567c7dee  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.3 -->
## 4.0.0.2000004.3

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.3) · published 2026-11-25

Recorded 2026-11-25 11:37 EET (UTC+2):

```
1ca7da50ceeecc85d316a40e7b6192fda1ee8b72e43519f427d3c5c2a96b58c7  AutoPkg-Assets.pkg
8958d255b116cbf115a5d4d4a8077a931db58a117b118495fe977aff45e28411  BridgePatcher-Uninstaller.pkg
f5b60b16db126ca87ce883fc31c7259bd382ecbfeabbd8c87a728455c06aa61d  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.2 -->
## 4.0.0.2000004.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.2) · published 2026-11-25

Recorded 2026-11-25 00:35 EET (UTC+2):

```
5887ea4b7ce86bf232ee51e05b95b5f90509d7c41e6b7da67c4bb6f84363ef56  AutoPkg-Assets.pkg
cb1aa72d27dfabc6e833efa627014309265c32c2f41fe4bc835f8a0e0231dd7a  BridgePatcher-Uninstaller.pkg
e91f8f13042e2fef9907b0461350e3b578391ade5809d80572fc135dad58d045  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.1 -->
## 4.0.0.2000004.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.1) · published 2026-11-24

Recorded 2026-11-24 23:08 EET (UTC+2):

```
cace7b346a446dcee3eb8c17d9e2332c6a416ff0bbe136a963abe089e2a71d52  AutoPkg-Assets.pkg
0f1e354f0945bba4cd382986fb1ea42de39d2fe535e6d56920616af56bca6ac5  BridgePatcher-Uninstaller.pkg
71cc8ba09dfae45b83c2ac132db5d19280b5df932a5afee2129ec5089428ee78  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.8 -->
## 4.0.0.2000004.0.0.8 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.8) · published 2026-11-23

Recorded 2026-11-24 00:06 EET (UTC+2):

```
ae4cfc4a826475338e7903bf751953ccebbbe95041e4b68ca151a05c60b8a29d  AutoPkg-Assets.pkg
d80ece44d458a8ef5893be692b598c3f666011a13895d48f1c3c1d4914398383  BridgePatcher-Uninstaller.pkg
93fcbc1b38eaaaaef336a4f0daa3032a8e4cdf6ee31a1092dcf9a76e31491e15  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.7 -->
## 4.0.0.2000004.0.0.7 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.7) · published 2026-11-23

Recorded 2026-11-23 01:03 EET (UTC+2):

```
9978d2b8053d7fbedce95869b57034f7e55306fbc09b0888936d2cad392dadca  AutoPkg-Assets.pkg
bec64cc5a8b932773ee6710c169687fc4c96e9df06c761058cc5e6fe1fd2ac5b  BridgePatcher-Uninstaller.pkg
4f00d51a57bc8bb736c684949f99a4ad36e74f1f58739e63c8ceff3cb787353a  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.8.1 -->
## 4.0.0.2000003.8.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.8.1) · published 2026-11-23

Recorded 2026-11-23 00:21 EET (UTC+2):

```
c15ebc77a190885fa3190d02ee1b949559493501133efd6bb4e5f9d2118ecb43  AutoPkg-Assets.pkg
1c184e0f143e2058d068dc8180d1fd72919d3d9d96296327867aa512a10986c2  BridgePatcher-Uninstaller.pkg
aab21b5e5be5de2f351879beba6a385433706d1efeeef0750b6f211aa0d24f5c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.6 -->
## 4.0.0.2000004.0.0.6 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.6) · published 2026-11-22

Recorded 2026-11-22 14:04 EET (UTC+2):

```
637f86c5963733a7a0d7c217bc112eb2a6e84d2484b6bf86b00211c041244045  AutoPkg-Assets.pkg
d8487e29a3e10b94c5a15f6ebc0027ecf199acc2699fddf7a78e901ff1b4da67  BridgePatcher-Uninstaller.pkg
97bdcc15db2d805206c3024e946674760a6d73959fc7fba3806e61f8d922c40c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.5 -->
## 4.0.0.2000004.0.0.5 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.5) · published 2026-11-22

Recorded 2026-11-22 05:53 EET (UTC+2):

```
162fac73a129ff415f5515a836a1c01a01c6d8be1c099eaa4b7f1e813bd1a1a9  AutoPkg-Assets.pkg
790bdf7fc7eefcfafe3ba53b6671e70d69cee1f7ae2ef8e1730094641bd6e8ed  BridgePatcher-Uninstaller.pkg
4d2f6f80ba691e6fe86ebb6d6109e3f14bfcf2469dd71422f4a0785dee3c4bad  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.4 -->
## 4.0.0.2000004.0.0.4 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.4) · published 2026-11-21

Recorded 2026-11-21 19:02 EET (UTC+2):

```
aa62c9ef064d74734f114ecc9f68f600a7b361f4d4f4f6ba23de9cc6562ed9ed  AutoPkg-Assets.pkg
5f482a4ae7a6bb1676a99de200de5a355f2f8ec85a9db505e5aecb8e212cbe3c  BridgePatcher-Uninstaller.pkg
d8bf2e586e26ad10064c2d850fbefe8df6915ab645cdb1dc863d94c29fe6fb06  BridgePatcher.pkg
```

> [!WARNING]
> Changed after its checksum was first recorded, recorded 2026-11-21 19:19 EET (UTC+2). The first checksum of each file is the one listed above.

```
8afdf1273805ac0cfbe0d48e73b995276794367d79f5dea980c3b3561bbcf760  AutoPkg-Assets.pkg
53e1bbb089ec44af2459e74ad3d8d3f63abf973cd41aae72c7756bf97920515e  BridgePatcher-Uninstaller.pkg
b764105ce893295adc8507495db2a809fca0ab9dcb1fe865c138c699ca81374b  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.8 -->
## 4.0.0.2000003.8

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.8) · published 2026-11-21

Recorded 2026-11-21 18:51 EET (UTC+2):

```
dbf7513866908e98da72d556d027eb9c471c3568e79d7313e91a3e0255f5193f  AutoPkg-Assets.pkg
ff1686bbbef62b328a26a04260813ef06797c08bdc562ad9f6cebe46d53843fd  BridgePatcher-Uninstaller.pkg
d8527e34d99906d857aac03c1372868d431aa95e8273975453fb50887808c710  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.3 -->
## 4.0.0.2000004.0.0.3 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.3) · published 2026-11-21

Recorded 2026-11-21 17:39 EET (UTC+2):

```
72232ac10d1ed720323d211572e662d7af650f2d0690d1753c2dcfea8c47e19b  AutoPkg-Assets.pkg
461c10977767891efd51583ee5517ebbd72bf0ec5bdf496a65e8ee583f9fd152  BridgePatcher-Uninstaller.pkg
f2ab60ceb8f3aca1393cae634b36992f5126b18988a9fba4b83d0b56e4770669  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.2 -->
## 4.0.0.2000004.0.0.2 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.2) · published 2026-11-21

Recorded 2026-11-21 14:36 EET (UTC+2):

```
8e4e23af03b624b3bdcbbfb234491ec5c8711cee30f7a6284b25307d48f2a3c0  AutoPkg-Assets.pkg
d0bb22455ee1c8d58b45ee99653f35604286c60d3376a2a79e3c079622960d38  BridgePatcher-Uninstaller.pkg
5d492fd7ee3a6392aa92f19326dcffd8761523004cdffe66d01bef2e26a34401  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004.0.0.1 -->
## 4.0.0.2000004.0.0.1 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004.0.0.1) · published 2026-11-21

Recorded 2026-11-21 13:44 EET (UTC+2):

```
8f4758aeaa6e82c819d0880066faa0bffdfde0d96cf7358e21afd52622db98d6  AutoPkg-Assets.pkg
fd4b2cf0dee4c16ddd66a3cc79ca91caf58610588a763718c1efdd5e06fdfa3d  BridgePatcher-Uninstaller.pkg
8b1b0896c1688a5bfd3e05f8e2fb9b39c78c279110d47fc4ba3a95b85fe0de23  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000004 -->
## 4.0.0.2000004 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000004) · published 2026-11-20

Recorded 2026-11-21 13:44 EET (UTC+2):

```
11a3ee9285a68a555cce0506ca203ad4c87ac70b1e8707c697e8a702688a914f  AutoPkg-Assets.pkg
40719f88acb929c62f261bdbe4572158a2efe063e147def0ea0ba0914203093d  BridgePatcher-Uninstaller.pkg
f8a7dff22a41c565d86be29fe19bd2e7c9deff1f9925d6c9aceb509381810e63  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.7.1 -->
## 4.0.0.2000003.7.1 (pre-release)

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.7.1) · published 2026-11-18

Recorded 2026-11-21 13:44 EET (UTC+2):

```
b15e6a5e818b709b9527e5cd6c97aea37d2d481a14829e352dabd07d438edf0f  AutoPkg-Assets.pkg
1c549dae49e437435a89f48c2722801895a3af3b8456a420c9155ee43d977546  BridgePatcher-Uninstaller.pkg
aea4d3c6a3a4aba4e527257828eb6634cd2ca33341ef8ac96be161cabd95024c  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.7 -->
## 4.0.0.2000003.7

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.7) · published 2026-11-21

Recorded 2026-11-21 13:36 EET (UTC+2):

```
817deb75d34b2a661a46cbf98c78833e3f74463a28ae9fa41cd84824ea8f86e0  AutoPkg-Assets.pkg
44fe8063dce741697670b71ff5792e8a6a4e1d3e90b0852760a25c082b153baa  BridgePatcher-Uninstaller.pkg
0e520ec8f5c3d016ee7108da7cda6316a37ec4a83823e79651e3aaf417be5f47  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.6 -->
## 4.0.0.2000003.6

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.6) · published 2026-11-15

Recorded 2026-11-15 23:57 EET (UTC+2):

```
61218a25ea5361e4fc11383e1409b7bd399d7536c54e908583331f17db4b0edc  AutoPkg-Assets.pkg
a0b4e77ff70aa17c3bb20c50b3d9c33e7fa8684e7d5b90e43371ce86c2d6fe28  BridgePatcher-Uninstaller.pkg
fd939de7e292b51a86684d9b4471b1ee9807f761383b460cc1e2308c686e68da  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.5 -->
## 4.0.0.2000003.5

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.5) · published 2026-11-15

Recorded 2026-11-15 13:55 EET (UTC+2):

```
a4c7b0182e5ed7cd3b375d3fa69bdb789e00e5922171b49f292da0ddbeac4322  AutoPkg-Assets.pkg
a08a20e0c18e8f6ab088ac66ad64812191aaf1f9f9d60c26c8eea93c7bf8eeb9  BridgePatcher-Uninstaller.pkg
05507181ec4b558c59836360f75471e0c24113f4ebd2b79cc5c9b71e2ebbea50  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.4 -->
## 4.0.0.2000003.4

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.4) · published 2026-11-14

Recorded 2026-11-15 00:17 EET (UTC+2):

```
65b11f9c2dcd60975ca158d198c10cc3eb3e4a9e6dbe0fbbebcd07ff722be270  AutoPkg-Assets.pkg
ad064ab2d695786b574c2f490c963939724a8aa5f47ae8d8c3f2fac13106f6b6  BridgePatcher-Uninstaller.pkg
25d34818a9ca7d557e1d8b728c34c419913707a86e1e25dd0c8df398fe429539  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.3 -->
## 4.0.0.2000003.3

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.3) · published 2026-11-14

Recorded 2026-11-15 00:17 EET (UTC+2):

```
84d9ffcea969120f0a6cec5d0dbc755bf0d801d91192b0e3ccb36fe015a74c54  AutoPkg-Assets.pkg
d6c0d88aefdf965df4d35edb4952a117455d8c6727f88ec0d2d9f1f5d7b74572  BridgePatcher-Uninstaller.pkg
0f4e2359bf49c85b6036801cc01d18c6dd8ff55d5361f8d29abeb117fda5a396  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.2 -->
## 4.0.0.2000003.2

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.2) · published 2026-11-13

Recorded 2026-11-15 00:18 EET (UTC+2):

```
35fa9abfbbe77a07df136a84f4dba9932d9c3a5199b6642c24ecd4896223b390  AutoPkg-Assets.pkg
ec0e9f7edb261649ef67612b923e0a16ccf3a2ab27ebfd25f4ae14b2226d8883  BridgePatcher-Uninstaller.pkg
8d7b3ab83db7fce8cae9094ff5a5ecee5be52fd4ae4c852e21e3af1db94009c0  BridgePatcher.pkg
```

<!-- release: 4.0.0.2000003.1 -->
## 4.0.0.2000003.1

[Release page](https://github.com/bridgepatcher/BridgePatcher/releases/tag/4.0.0.2000003.1) · published 2026-11-09

Recorded 2026-11-15 00:18 EET (UTC+2):

```
4842b099b339772aadb2f629c26d4d367e7aad35c4f15625356c1ff053e96c6c  AutoPkg-Assets.pkg
beb9ecffb2aeb350e3e4cfff824336d668810c65f4117c629b9114288e3ad347  BridgePatcher-Uninstaller.pkg
f9a67e9b372ca08627f009f93ec706700b971f20fa7e5973845d7b3e2e69867f  BridgePatcher.pkg
```
