package search

// For tests that look at the whole way from a question to an answer.
type Question = question

func (q question) Ask() string    { return q.ask }
func (q question) Answer() string { return q.answer }

var (
	Corpus     = corpus
	Questions  = questions
	OtherWords = otherWords
)
