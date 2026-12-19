# India Scam Message Detector

Scam messages in India now cover fake KYC alerts, UPI refunds, electricity disconnection threats, "digital arrest" calls and part-time job offers, often in Hinglish. This project fine-tunes a small open model to read one SMS or WhatsApp message and explain, in the same language, whether it looks like a scam and what to do next.

Built for the Adaptive Intelligence Challenge (Adaption × HackCulture).

## Links

- Model on Hugging Face: https://huggingface.co/Niranjanadhav/india-scam-message-detector
- Dataset on Hugging Face: https://huggingface.co/datasets/Niranjanadhav/india-scam-messages
- Model on Kaggle: https://www.kaggle.com/models/niranjanadhav/india-scam-message-detector
- Results page, built with Visualize: https://my-app-lcpan0.adaptionlabs.app

## Results

| | Base model | Base model shown 3 examples | Our model |
|---|---|---|---|
| Label accuracy, 105 held-out messages | 49.5% | 67.6% | **81.9%** |
| Scams labelled scam | 63.8% | 80.9% | **87.2%** |
| Scams labelled safe | 0 of 47 | 0 of 47 | **0 of 47** |
| Safe messages wrongly called scam | 19.4% | 6.5% | **3.2%** |
| Adaption win rate on our dataset | 24% | not tested | **76%** |

Always answering "scam" would score 44.8% on this test set, so that is the score to beat. The test set is small: the 95% range for our model is about 74% to 88%. A win rate shows which answer Adaption's evaluation preferred; it is not accuracy.

## How we used Adaption

| Tool | Use |
|---|---|
| Adaptive Data | Generated two batches of messages (1,000 and 600 rows) |
| AutoScientist | Fine-tuned Qwen3-4B-Base on 597 of our rows plus 410 generic rows |
| Visualize | Built the results page: base model against ours, where our model was right and wrong, and three real test answers |

**What we learned**

- **Batch 1 had a shortcut in it:** 89% of messages from unknown numbers were scams, so a model could have learned "unknown number means scam". Batch 2 and balancing brought that down to about 52%.
- **Importing our cleaned data rewrote the answers.** In 97 rows we compared, 35 labels had changed, all towards higher risk, and 81 scam types no longer matched our list. We trained on our original answers instead.

## Reproduce the dataset

You need Python 3 (we used 3.13) and no extra packages. Run from the project folder:

```bash
mkdir -p build/clean build/final
python scripts/extract.py data/raw/india_scam_message_detect.jsonl build/batch1.json
python scripts/extract.py data/raw2/indian_sms_whatsapp_safety.jsonl build/batch2.json
python scripts/clean.py build/batch1.json build/clean scripts/advice_overrides.json
python scripts/merge.py build/batch2.json build/clean/scam_messages_clean.jsonl build/final
python scripts/validate.py build/final/train.jsonl
python scripts/validate.py build/final/test.jsonl
```

We reran this and got `train.jsonl` and `test.jsonl` files identical to ours. The raw batches are included because generating them again on Adaption would give different messages. Before release we withheld the text of 35 raw messages that may name real companies or people, masked phone numbers and replaced live links in the messages. None of the 35 were in the final dataset. `build/clean/cleaning_log.jsonl` and `build/final/merge_log.jsonl` record why rows were dropped, changed or left out.

## Reproduce the training

1. Make a copy of `train.jsonl` with only `prompt` and `completion`, and upload it to Adaption.
2. Run the import with every recipe option turned off.
3. In AutoScientist, choose Instruction Tuning and Tiny AutoScientist.
4. Set the completion column to **Original completion**. The default is the rewritten one.
5. Set both augmentation sliders to 205 rows.
6. Keep the suggested recipe: Qwen3-4B-Base, LoRA rank 32, alpha 64, 4 epochs, learning rate 5e-5.

In our run, AutoScientist ended with a learning rate of 1e-4 and dropout of 0.05. It searches for the best configuration, so a new run may not give identical weights.

## Reproduce the evaluation

Run `notebooks/evaluate_kaggle.ipynb` on a GPU, or use the script directly:

```bash
pip install torch transformers peft accelerate
python scripts/evaluate.py predict --test data/final/test.jsonl --train data/final/train.jsonl --adapter ADAPTER_FOLDER --out preds
python scripts/evaluate.py score --test data/final/test.jsonl --preds "preds/*.jsonl"
```

It compares the base model, the base model shown three training examples, and our model. The run took about 14 minutes on a free Kaggle T4 GPU. The results are at the top of this page.

## Limitations

The data is synthetic, the test set is small and from the same generator, and Hinglish coverage is limited. Treat the output as a second opinion, not a verdict. The model card has the full list.

If money has been lost in India, call **1930** or report it at **cybercrime.gov.in**.

## Licence

The code, data, model weights and documentation in this project are released under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/): you can use, share and adapt them for non-commercial purposes if you give credit.

The base model, [Qwen3-4B-Base](https://huggingface.co/Qwen/Qwen3-4B-Base) by the Qwen team, keeps its own [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0) licence, as do the tokenizer files that come from it.
