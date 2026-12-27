# Japan walking road data

This repository processes the [Geofabrik Japan extract](https://download.geofabrik.de/asia/japan.html) for RunArtWalk. Data © [OpenStreetMap contributors](https://www.openstreetmap.org/copyright), adapted database under [ODbL 1.0](https://opendatacommons.org/licenses/odbl/1-0/). [Access and privacy](https://runartwalk-japan-roads.pages.dev/).

The scheduled job checks the current version, extracts eligible walking segments from sorted OSM PBF, and validates the compact tiles before publication. A manual run defaults to validation only. The signing secret is needed only to publish. The job uses a standard Linux runner, no artifact storage and no third-party delivery credentials.

To reproduce locally, use the commands in the workflow in an empty working directory. Each uncompressed v4 tile consists of a JSON header, LF, and varint streams for increasing OSM IDs, zigzag microdegree deltas per axis, and adjacency lists with direction and stair flags. Tile IDs are latitude and longitude rounded down to tenths of a degree and scaled by 100. Check local conditions before walking.
