//go:build race

package agent

// raceEnabled: the race detector slows memory access several times over;
// time budgets in tests are scaled by raceSlowdown under it.
const raceEnabled = true

const raceSlowdown = 10
