// Package billing defines the plans, their limits and the Stripe integration.
package billing

// Plan limits. Prices shown here are display values; the amount actually
// charged is whatever the Stripe Price (STRIPE_PRICE_*) is configured to.
type Plan struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	PriceUSD       int    `json:"price_usd_month"`
	MaxDomains     int    `json:"max_domains"`
	MaxScansMonth  int    `json:"max_scans_per_month"`
	ScheduledScans bool   `json:"scheduled_scans"` // planned feature, advertised per plan
	StripePriceID  string `json:"-"`
}

const (
	Free     = "free"
	Pro      = "pro"
	Business = "business"
)

type Catalog struct{ plans []Plan }

func NewCatalog(proPriceID, businessPriceID string) *Catalog {
	return &Catalog{plans: []Plan{
		{ID: Free, Name: "Free", PriceUSD: 0, MaxDomains: 1, MaxScansMonth: 5},
		{ID: Pro, Name: "Pro", PriceUSD: 29, MaxDomains: 10, MaxScansMonth: 200, ScheduledScans: true, StripePriceID: proPriceID},
		{ID: Business, Name: "Business", PriceUSD: 99, MaxDomains: 100, MaxScansMonth: 2000, ScheduledScans: true, StripePriceID: businessPriceID},
	}}
}

func (c *Catalog) All() []Plan { return c.plans }

func (c *Catalog) Get(id string) (Plan, bool) {
	for _, p := range c.plans {
		if p.ID == id {
			return p, true
		}
	}
	return Plan{}, false
}

// ByPriceID maps a Stripe price back to our plan (used by webhooks).
func (c *Catalog) ByPriceID(priceID string) (Plan, bool) {
	for _, p := range c.plans {
		if p.StripePriceID != "" && p.StripePriceID == priceID {
			return p, true
		}
	}
	return Plan{}, false
}

// Purchasable reports whether checkout can be offered for the plan.
func (p Plan) Purchasable() bool { return p.StripePriceID != "" }

// ActiveStatus: these Stripe statuses keep paid features on.
// past_due keeps access during Stripe's automatic retry period.
func ActiveStatus(s string) bool {
	return s == "active" || s == "trialing" || s == "past_due"
}
