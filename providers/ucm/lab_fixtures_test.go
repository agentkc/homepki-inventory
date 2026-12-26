package ucm

import (
	"fmt"
	"testing"
)

var baselineFixtureNames = map[int64]string{
	1:  "server01.lab.example",
	2:  "server02.lab.example",
	3:  "server03.lab.example",
	4:  "server04.lab.example",
	5:  "*.lab.example",
	6:  "multi.lab.example",
	7:  "urgent.lab.example",
	8:  "ecc.lab.example",
	9:  "client01.lab.example",
	10: "pqc.lab.example",
	11: "csr.lab.example",
}

func partitionLabFixtures(
	inventory []Certificate,
	mode string,
) ([]Certificate, map[string]Certificate, error) {

	expected := make(map[string]bool)

	switch mode {
	case "", "baseline":

	case "uri":
		expected["uri.lab.example"] = true

	case "extended":
		expected["uri.lab.example"] = true
		expected["upn.lab.example"] = true

	default:
		return nil, nil, fmt.Errorf(
			"unsupported laboratory fixture mode",
		)
	}

	expectedTotal := len(baselineFixtureNames) +
		len(expected)

	if len(inventory) != expectedTotal {
		return nil, nil, fmt.Errorf(
			"expected %d fixtures, received %d",
			expectedTotal, len(inventory),
		)
	}

	baseline := make([]Certificate, 0, 11)
	extended := make(map[string]Certificate)

	seenIDs := make(map[int64]bool)
	seenNames := make(map[string]bool)

	for _, row := range inventory {
		if row.ID <= 0 {
			return nil, nil, fmt.Errorf(
				"invalid fixture ID",
			)
		}

		if seenIDs[row.ID] {
			return nil, nil, fmt.Errorf(
				"duplicate fixture ID %d", row.ID,
			)
		}

		if seenNames[row.CommonName] {
			return nil, nil, fmt.Errorf(
				"duplicate fixture common name",
			)
		}

		seenIDs[row.ID] = true
		seenNames[row.CommonName] = true

		if name, ok := baselineFixtureNames[row.ID]; ok {
			if row.CommonName != name {
				return nil, nil, fmt.Errorf(
					"baseline fixture ID %d identity mismatch",
					row.ID,
				)
			}

			baseline = append(baseline, row)
			continue
		}

		if !expected[row.CommonName] {
			return nil, nil, fmt.Errorf(
				"unexpected extended fixture ID %d",
				row.ID,
			)
		}

		extended[row.CommonName] = row
	}

	for id := range baselineFixtureNames {
		if !seenIDs[id] {
			return nil, nil, fmt.Errorf(
				"missing baseline fixture ID %d", id,
			)
		}
	}

	for name := range expected {
		if _, ok := extended[name]; !ok {
			return nil, nil, fmt.Errorf(
				"missing expected extended fixture",
			)
		}
	}

	return baseline, extended, nil
}

func TestLabFixturePartition(t *testing.T) {
	makeBaseline := func() []Certificate {
		rows := make([]Certificate, 0, 11)

		for id := int64(1); id <= 11; id++ {
			rows = append(rows, Certificate{
				ID:         id,
				CommonName: baselineFixtureNames[id],
			})
		}

		return rows
	}

	uri := Certificate{
		ID:         20,
		CommonName: "uri.lab.example",
	}

	upn := Certificate{
		ID:         21,
		CommonName: "upn.lab.example",
	}

	cases := []struct {
		name         string
		mode         string
		modify       func([]Certificate) []Certificate
		wantExtended int
		wantError    bool
	}{
		{
			"baseline-default",
			"",
			func(rows []Certificate) []Certificate {
				return rows
			},
			0, false,
		},
		{
			"baseline-explicit",
			"baseline",
			func(rows []Certificate) []Certificate {
				return rows
			},
			0, false,
		},
		{
			"uri-extension",
			"uri",
			func(rows []Certificate) []Certificate {
				return append(rows, uri)
			},
			1, false,
		},
		{
			"complete-extension",
			"extended",
			func(rows []Certificate) []Certificate {
				return append(rows, upn, uri)
			},
			2, false,
		},
		{
			"unexpected-extension",
			"baseline",
			func(rows []Certificate) []Certificate {
				return append(rows, uri)
			},
			0, true,
		},
		{
			"missing-baseline",
			"baseline",
			func(rows []Certificate) []Certificate {
				return rows[:10]
			},
			0, true,
		},
		{
			"duplicate-id",
			"baseline",
			func(rows []Certificate) []Certificate {
				rows[10].ID = rows[0].ID
				return rows
			},
			0, true,
		},
		{
			"duplicate-name",
			"baseline",
			func(rows []Certificate) []Certificate {
				rows[10].CommonName = rows[0].CommonName
				return rows
			},
			0, true,
		},
		{
			"changed-baseline-identity",
			"baseline",
			func(rows []Certificate) []Certificate {
				rows[0].CommonName = "incorrect.lab.example"
				return rows
			},
			0, true,
		},
		{
			"missing-uri",
			"uri",
			func(rows []Certificate) []Certificate {
				return rows
			},
			0, true,
		},
		{
			"unexpected-upn",
			"uri",
			func(rows []Certificate) []Certificate {
				return append(rows, upn)
			},
			0, true,
		},
		{
			"missing-upn",
			"extended",
			func(rows []Certificate) []Certificate {
				return append(rows, uri)
			},
			0, true,
		},
		{
			"invalid-mode",
			"unknown",
			func(rows []Certificate) []Certificate {
				return rows
			},
			0, true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows := tc.modify(makeBaseline())

			baseline, extended, err :=
				partitionLabFixtures(rows, tc.mode)

			if (err != nil) != tc.wantError {
				t.Fatalf("Unexpected partition result: %v", err)
			}

			if err != nil {
				return
			}

			if len(baseline) != 11 ||
				len(extended) != tc.wantExtended {

				t.Fatal("Incorrect fixture partition")
			}
		})
	}
}
