package procfs

import (
	"encoding/binary"
	"fmt"
)

const auxiliaryVectorClockTicks = 17

func parseClockTicksFromAuxiliaryVector(data []byte) (uint64, error) {
	if len(data) < 16 {
		return 0, fmt.Errorf("auxiliary vector is too short")
	}
	for offset := 0; offset+16 <= len(data); offset += 16 {
		key := binary.NativeEndian.Uint64(data[offset : offset+8])
		value := binary.NativeEndian.Uint64(data[offset+8 : offset+16])
		if key == 0 {
			break
		}
		if key == auxiliaryVectorClockTicks {
			return value, nil
		}
	}
	return 0, fmt.Errorf("AT_CLKTCK is not present")
}
